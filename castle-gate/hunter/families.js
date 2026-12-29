/**
 * Castle Hunter — test families. Every family is passive or "inert-probe" only:
 *   - methods GET / HEAD / OPTIONS only (enforced again in the HTTP client);
 *   - no form submission, no credentials, no login attempts, no payload that writes or deletes;
 *   - markers are inert strings or *.invalid URLs (RFC 2606: never resolvable, never fetched).
 * References: OWASP Top 10 2021, OWASP Web Security Testing Guide v4.2 (WSTG), MITRE CWE.
 */

'use strict';

const FAMILIES = Object.freeze({
  'sensitive-files': {
    title: 'Exposed sensitive files (.env, .git, backups, .DS_Store, server-status, source maps)',
    refs: ['OWASP A05:2021 Security Misconfiguration', 'WSTG-CONF-04', 'CWE-538', 'CWE-527', 'CWE-540'],
    method: 'GET of well-known paths; a hit needs content validation (not just HTTP 200) and must differ from the soft-404 page'
  },
  'security-txt': {
    title: 'security.txt presence (RFC 9116)',
    refs: ['RFC 9116', 'OWASP A05:2021', 'CWE-1059'],
    method: 'GET /.well-known/security.txt; must be text/plain with a Contact: field'
  },
  'directory-listing': {
    title: 'Directory listing enabled',
    refs: ['WSTG-CONF-04', 'CWE-548', 'OWASP A05:2021'],
    method: 'GET of common directory paths, look for auto-index markers'
  },
  'admin-panels': {
    title: 'Admin / login panel discovery (report only)',
    refs: ['WSTG-CONF-05', 'CWE-200', 'OWASP A05:2021'],
    method: 'GET of common admin paths; reported as INFO. Nothing is submitted, no credential is tried'
  },
  'open-redirect': {
    title: 'Open redirect through common parameters',
    refs: ['WSTG-CLNT-04', 'CWE-601', 'OWASP A01:2021 Broken Access Control'],
    method: 'GET with redirect parameters set to https://<run marker>.invalid/; only the Location header is inspected (never followed)'
  },
  'reflected-input': {
    title: 'Unescaped reflection of input in HTML (XSS precondition)',
    refs: ['WSTG-INPV-01', 'CWE-79', 'OWASP A03:2021 Injection'],
    method: 'GET with an inert unique marker containing < " \' (no script, no event handler); finding only when it comes back unescaped in an HTML response'
  },
  cors: {
    title: 'CORS misconfiguration (Origin reflection with credentials)',
    refs: ['WSTG-CLNT-07', 'CWE-942', 'OWASP A05:2021'],
    method: 'GET with Origin: https://<run marker>.invalid and Origin: null; inspect Access-Control-Allow-* headers'
  },
  clickjacking: {
    title: 'Clickjacking protection (X-Frame-Options / CSP frame-ancestors)',
    refs: ['WSTG-CLNT-09', 'CWE-1021', 'OWASP A05:2021'],
    method: 'response headers of the home page'
  },
  'security-headers': {
    title: 'Missing or weak security headers (HSTS, CSP, nosniff, Referrer-Policy, Permissions-Policy)',
    refs: ['OWASP A05:2021', 'OWASP Secure Headers Project', 'CWE-693', 'CWE-319'],
    method: 'response headers of the home page, validated with the deploy-config probe validators'
  },
  'mixed-content': {
    title: 'Mixed content on HTTPS pages',
    refs: ['OWASP A02:2021 Cryptographic Failures', 'CWE-319', 'W3C Mixed Content'],
    method: 'static scan of the home page HTML for http:// subresources and form actions'
  },
  cookies: {
    title: 'Cookies without Secure / HttpOnly / SameSite',
    refs: ['WSTG-SESS-02', 'CWE-614', 'CWE-1004', 'CWE-1275'],
    method: 'Set-Cookie headers seen on any response (values are redacted in the log)'
  },
  'verbose-errors': {
    title: 'Verbose errors / stack traces / debug pages',
    refs: ['WSTG-ERRH-01', 'CWE-209', 'OWASP A05:2021'],
    method: 'random non-existent path and a malformed percent-encoding; response bodies of every request are scanned for stack-trace patterns'
  },
  'outdated-libraries': {
    title: 'Outdated client-side libraries (version banners)',
    refs: ['OWASP A06:2021 Vulnerable and Outdated Components', 'CWE-1104', 'CWE-1395'],
    method: 'script URLs of the home page and up to 3 same-origin scripts, matched against Castle Hunter\'s own small signature list'
  },
  'http-methods': {
    title: 'Dangerous HTTP methods advertised (TRACE / TRACK)',
    refs: ['WSTG-CONF-06', 'CWE-693', 'CWE-16'],
    method: 'OPTIONS / and the Allow header only. TRACE, PUT, DELETE and other methods are NEVER sent'
  },
  'host-header': {
    title: 'Host header injection / reflection',
    refs: ['WSTG-INPV-17', 'CWE-644', 'OWASP A03:2021'],
    method: 'GET / with X-Forwarded-Host (and a second request with Host) set to <run marker>.invalid; inspect Location and body'
  },
  'subdomain-takeover': {
    title: 'Subdomain takeover candidates (dangling CNAME)',
    refs: ['WSTG-CONF-10', 'CWE-350', 'OWASP A05:2021'],
    method: 'DNS only (castle-gate monitor DNS checks): CNAME chains of scope.subdomains pointing at takeover-prone providers with NXDOMAIN targets. No HTTP request to subdomains'
  }
});

const FAMILY_IDS = Object.freeze(Object.keys(FAMILIES));

module.exports = { FAMILIES, FAMILY_IDS };
