/**
 * Castle Security & Quality Gate — Live-site evidence sensor (opt-in: `scan --live`).
 *
 * Observes the DEPLOYED site named by --site-url and turns what it sees into CQS evidence:
 *
 *   SEC-01.1  TLS: chain validates against the trust store, hostname matches, TLS >= 1.2,
 *             certificate not expiring within 30 days (registry: "no expiration < 30 days").
 *   SEC-01.2  http://host/ answers a PERMANENT redirect (301/308) to https://same-host.
 *   SEC-02.1..SEC-02.6, SEC-05.3, PER-05.1  response headers of the home page and up to 5 more
 *             same-origin pages (sitemap or --live-path), validated with the SAME validators the
 *             deploy-config probe uses.
 *   PER-04.3  Content-Encoding br/gzip on compressible text >= 1400 bytes.
 *   PER-04.4  ALPN h2 negotiated.
 *   SEC-05.2  two random non-existent paths: no stack trace / debug dump in the error response.
 *
 * Safety & determinism contract:
 *   - Runs ONLY when the operator passes --live (never by default, never from repository config).
 *   - node:http / node:https / node:tls only; agent:false (no pooling), no cookie jar, no
 *     credentials, fixed User-Agent "Castle-Gate-Live/<version>", GET only.
 *   - One operator-only exception (--live-bypass-header <name>): a single extra request header
 *     whose VALUE comes only from the environment variable CASTLE_LIVE_BYPASS_HEADER_VALUE (never
 *     argv), e.g. Vercel's `x-vercel-protection-bypass` for a protected preview deployment. It is
 *     sent only over https to the exact --site-url host (never over plain http; redirects off the
 *     host are never followed) and the value is redacted from every log, detail and the evidence.
 *   - 10 s per request, 60 s total, at most 20 network operations; redirects are never followed
 *     automatically: each Location is inspected, and only same-host https hops are followed.
 *   - Any network error / DNS failure / timeout => UNEXECUTED with the reason (never PASS).
 *   - Header evidence is only taken from an endpoint whose TLS identity validated; if TLS does not
 *     validate, header controls are UNEXECUTED (an unauthenticated endpoint proves nothing).
 *   - The full observation (requests, statuses, headers, TLS facts, timestamps) is bound into
 *     gate_evidence.live_site with the SHA-256 of its RFC 8785 canonical JSON. It is the observed
 *     state of the deployment at time T, NOT proof that the scanned commit is what is deployed.
 */

'use strict';

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const zlib = require('zlib');
const crypto = require('crypto');
const fs = require('fs');

const { canonicalize } = require('../../crypto/canonicalizer');
const { rankOf } = require('../ingestion/common');
const {
  validateCsp, validateHsts, validateNosniff, validateReferrerPolicy, validatePermissionsPolicy,
  validateXfo, validateFrameAncestors, parseCsp, cacheDirectives, LONG_CACHE_MIN_MAX_AGE
} = require('../../analyzers/deploy-config-probe');

const LIVE_SCHEMA = 'castle-gate/live-site/v1';
const LIVE_BYPASS_ENV = 'CASTLE_LIVE_BYPASS_HEADER_VALUE';
const REDACTED = '<redacted>';
const MIN_BYPASS_VALUE_LENGTH = 16;
const MAX_BYPASS_VALUE_LENGTH = 1024;
// Header names an operator may never override: framing, identity of the request, cookies.
const FORBIDDEN_EXTRA_HEADERS = new Set(['host', 'connection', 'keep-alive', 'upgrade', 'te', 'trailer', 'transfer-encoding',
  'content-length', 'content-type', 'content-encoding', 'cookie', 'cookie2', 'user-agent', 'accept', 'accept-encoding',
  'expect', 'origin', 'referer', 'forwarded', 'via']);
const EVIDENCE_KIND = 'live_site_observation';
const TOOL_NAME = 'Castle-Gate-Live';
const SCOPE_STATEMENT = 'Observed state of the deployment at time T (observed_at), not proof that the scanned commit is what is deployed.';

const REQUEST_TIMEOUT_MS = 10000;
const TOTAL_TIMEOUT_MS = 60000;
const MAX_REQUESTS = 20;
const MAX_EXTRA_PATHS = 5;
const MAX_REDIRECT_HOPS = 3;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_DECODED_BYTES = 8 * 1024 * 1024;
const MAX_CA_BYTES = 1024 * 1024;
const CERT_MIN_DAYS_LEFT = 30;
const COMPRESSION_MIN_BYTES = 1400;
const NOT_FOUND_PROBES = 2;
const MAX_ASSET_PROBES = 2;

const LIVE_CONTROLS = Object.freeze(['SEC-01.1', 'SEC-01.2', 'SEC-02.1', 'SEC-02.2', 'SEC-02.3', 'SEC-02.4', 'SEC-02.5', 'SEC-02.6',
  'SEC-05.2', 'SEC-05.3', 'PER-05.1', 'PER-04.3', 'PER-04.4']);
const HEADER_CONTROLS = ['SEC-02.1', 'SEC-02.2', 'SEC-02.3', 'SEC-02.4', 'SEC-02.5', 'SEC-02.6', 'SEC-05.3', 'PER-05.1', 'PER-04.3'];

const STACK_PATTERNS = [
  ['node-stack-frame', /\bat [^\s()<>]{1,200} \((?:\/|[A-Za-z]:\\|file:|node:|webpack:)[^)\n]{0,300}:\d+:\d+\)/],
  ['node-stack-frame', /\bat (?:\/|[A-Za-z]:\\|file:\/\/)[^\s)\n]{1,300}:\d+:\d+/],
  ['node-anonymous-frame', /\bat Object\.<anonymous>/],
  ['node_modules-path', /\bnode_modules[\/\\][^\s"'<>]{1,200}/],
  ['python-traceback', /Traceback \(most recent call last\)/],
  ['python-frame', /\bFile "[^"\n]{1,300}\.py", line \d+/],
  ['java-exception', /Exception in thread "/],
  ['java-frame', /\bat [\w$]+(?:\.[\w$<>]+)+\([\w$]+\.(?:java|kt|scala):\d+\)/],
  ['dotnet-exception', /\bSystem\.[A-Za-z.]{2,80}Exception\b|Server Error in '\/' Application/],
  ['php-error', /<b>(?:Fatal error|Parse error|Warning|Notice)<\/b>:|\bin \/[^\s<]{1,300}\.php on line \d+/],
  ['oracle-error', /\bORA-\d{5}\b/],
  ['sql-state', /\bSQLSTATE\b/],
  ['go-panic', /goroutine \d+ \[running\]/],
  ['debug-page', /Werkzeug Debugger|Whoops! There was an error|DEBUG = True|You're seeing this error because you have <code>DEBUG = True<\/code>/]
];
const DEBUG_HEADERS = ['x-debug-token', 'x-debug-token-link', 'x-debug-exception', 'x-debug-exception-file'];
const COMPRESSIBLE_TYPE = /^(text\/|application\/(javascript|x-javascript|ecmascript|json|ld\+json|manifest\+json|xml|xhtml\+xml|rss\+xml|atom\+xml)|image\/svg\+xml)/i;
const FINGERPRINTED_ASSET = /(^\/(_astro|_next\/static|assets)\/)|([.-][A-Za-z0-9_-]{8,}\.(js|mjs|css)$)/;

class LiveConfigError extends Error {
  constructor(message, flag) {
    super(flag ? `${flag}: ${message}` : message);
    this.name = 'LiveConfigError';
    this.flag = flag || null;
  }
}

// =============================================================================
// Operator options (validated before anything touches the network)
// =============================================================================

function toolVersion() {
  try { return String(require('../../../package.json').version); } catch (e) { return '0.0.0'; }
}

/** Validates one --live-path: an absolute same-origin path, no scheme, no authority, no control chars. */
function normalizeLivePath(p) {
  if (typeof p !== 'string' || p === '' || p.length > 2048) throw new LiveConfigError(`invalid path "${p}".`, '--live-path');
  if (!p.startsWith('/') || p.startsWith('//') || /[\s\0\\]/.test(p)) {
    throw new LiveConfigError(`"${p}" must be an absolute same-origin path starting with "/" (no scheme, host, backslash or whitespace).`, '--live-path');
  }
  let u;
  try { u = new URL(p, 'https://castle-gate.invalid'); } catch (e) { throw new LiveConfigError(`"${p}" is not a valid path.`, '--live-path'); }
  if (u.host !== 'castle-gate.invalid') throw new LiveConfigError(`"${p}" leaves the audited origin.`, '--live-path');
  return u.pathname + u.search;
}

/** Reads the operator --live-ca PEM: every block must be a parseable X.509 certificate. */
function readLiveCa(caPath) {
  let st;
  try { st = fs.statSync(caPath); } catch (e) { throw new LiveConfigError(`CA file not found: ${caPath}`, '--live-ca'); }
  if (!st.isFile()) throw new LiveConfigError(`not a regular file: ${caPath}`, '--live-ca');
  if (st.size > MAX_CA_BYTES) throw new LiveConfigError(`CA file exceeds ${MAX_CA_BYTES} bytes: ${caPath}`, '--live-ca');
  const text = fs.readFileSync(caPath, 'utf8');
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  if (blocks.length === 0) throw new LiveConfigError(`${caPath} contains no PEM CERTIFICATE block.`, '--live-ca');
  const certs = blocks.map((pem) => {
    let x;
    try { x = new crypto.X509Certificate(pem); } catch (e) { throw new LiveConfigError(`${caPath}: unparseable certificate (${e.message}).`, '--live-ca'); }
    return { pem, subject: x.subject, fingerprint256: x.fingerprint256 };
  });
  return { path: caPath, sha256: crypto.createHash('sha256').update(text).digest('hex'), certs };
}

/**
 * Validates the operator's extra header (name from argv, value ONLY from the environment).
 * @returns {{name: string, value: string}}
 */
function readBypassHeader(name, env) {
  const flag = '--live-bypass-header';
  if (typeof name !== 'string' || !/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(name)) {
    throw new LiveConfigError(`"${String(name).slice(0, 80)}" is not a valid HTTP header name.`, flag);
  }
  const lower = name.toLowerCase();
  if (FORBIDDEN_EXTRA_HEADERS.has(lower) || lower.startsWith('proxy-') || lower.startsWith('sec-') || lower.startsWith('content-')) {
    throw new LiveConfigError(`header "${lower}" may not be overridden.`, flag);
  }
  const value = env && typeof env === 'object' ? env[LIVE_BYPASS_ENV] : undefined;
  if (typeof value !== 'string' || value === '') {
    throw new LiveConfigError(`requires the header value in the environment variable ${LIVE_BYPASS_ENV} (values are never read from argv).`, flag);
  }
  if (value.length < MIN_BYPASS_VALUE_LENGTH || value.length > MAX_BYPASS_VALUE_LENGTH || !/^[\x21-\x7e]+$/.test(value)) {
    throw new LiveConfigError(`${LIVE_BYPASS_ENV} must be ${MIN_BYPASS_VALUE_LENGTH}..${MAX_BYPASS_VALUE_LENGTH} visible ASCII characters (no spaces or control characters).`, flag);
  }
  return Object.freeze({ name: lower, value });
}

/** Deep copy with every occurrence of `secret` in strings (values and keys) replaced by <redacted>. */
function redactSecret(value, secret) {
  if (!secret) return value;
  if (typeof value === 'string') return value.split(secret).join(REDACTED);
  if (Array.isArray(value)) return value.map(v => redactSecret(v, secret));
  if (value && typeof value === 'object' && !Buffer.isBuffer(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[redactSecret(k, secret)] = redactSecret(v, secret);
    return out;
  }
  return value;
}

/**
 * Validates the CLI live options. Throws LiveConfigError (CLI exit 3) on any invalid combination.
 * @param {{live?: boolean, livePaths?: string[], liveCaPath?: string|null, siteUrl?: string|null, liveBypassHeader?: string|null}} args
 * @param {Object} [env] environment holding CASTLE_LIVE_BYPASS_HEADER_VALUE (only read with --live-bypass-header)
 * @returns {null | {siteUrl: string, paths: string[], ca: Object|null, extraHeader?: {name: string, value: string}}}
 */
function prepareLiveOptions(args = {}, env = {}) {
  const livePaths = Array.isArray(args.livePaths) ? args.livePaths : [];
  if (!args.live) {
    if (livePaths.length > 0) throw new LiveConfigError('requires --live.', '--live-path');
    if (args.liveCaPath) throw new LiveConfigError('requires --live.', '--live-ca');
    if (args.liveBypassHeader !== undefined && args.liveBypassHeader !== null) throw new LiveConfigError('requires --live.', '--live-bypass-header');
    return null;
  }
  if (!args.siteUrl) throw new LiveConfigError('requires --site-url <https url> naming the deployed site to observe.', '--live');
  let u;
  try { u = new URL(args.siteUrl); } catch (e) { u = null; }
  if (!u || u.protocol !== 'https:' || !u.hostname || u.username || u.password) {
    throw new LiveConfigError(`--site-url must be an absolute https:// URL without credentials (got "${args.siteUrl}").`, '--live');
  }
  if (livePaths.length > MAX_EXTRA_PATHS) throw new LiveConfigError(`at most ${MAX_EXTRA_PATHS} paths may be given (got ${livePaths.length}).`, '--live-path');
  const paths = Array.from(new Set(livePaths.map(normalizeLivePath)));
  const ca = args.liveCaPath ? readLiveCa(args.liveCaPath) : null;
  const out = { siteUrl: args.siteUrl, paths, ca };
  if (args.liveBypassHeader !== undefined && args.liveBypassHeader !== null) out.extraHeader = readBypassHeader(args.liveBypassHeader, env);
  return out;
}

// =============================================================================
// Network primitives (budgeted, time-boxed, never follow redirects)
// =============================================================================

const NETWORK_ERROR_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL', 'EHOSTUNREACH',
  'ENETUNREACH', 'EHOSTDOWN', 'EPIPE', 'ECONNABORTED', 'EADDRNOTAVAIL', 'ERR_SOCKET_CLOSED', 'LIVE_TIMEOUT', 'LIVE_BUDGET', 'LIVE_DEADLINE']);
const TLS_TRUST_ERROR = /^(CERT_|UNABLE_TO_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|HOSTNAME_MISMATCH|INVALID_CA|PATH_LENGTH_EXCEEDED|INVALID_PURPOSE|CERT_UNTRUSTED|CERT_REJECTED|ERR_TLS_CERT_ALTNAME_INVALID|ERR_SSL_|ERR_TLS_)/;

function classifyError(err) {
  const code = (err && err.code) ? String(err.code) : 'UNKNOWN';
  if (NETWORK_ERROR_CODES.has(code)) return 'network';
  if (TLS_TRUST_ERROR.test(code)) return 'tls';
  return 'network'; // unknown failures are never a verdict: UNEXECUTED
}

function errorRecord(err) {
  return { code: (err && err.code) ? String(err.code) : 'UNKNOWN', message: String((err && err.message) || err).slice(0, 300), class: classifyError(err) };
}

function makeContext(opts) {
  const site = new URL(opts.siteUrl);
  const hostname = site.hostname.replace(/^\[|\]$/g, '');
  const port = site.port ? Number(site.port) : 443;
  const nowFn = typeof opts.now === 'function' ? opts.now : Date.now;
  const startMs = nowFn();
  const extraCa = opts.ca && Array.isArray(opts.ca.certs) ? opts.ca.certs.map(c => c.pem) : null;
  let trust;
  if (extraCa) {
    const base = typeof tls.getCACertificates === 'function' ? tls.getCACertificates('default') : tls.rootCertificates;
    trust = base.concat(extraCa); // ADDED to the default trust, never replacing it
  }
  return {
    site,
    hostname,
    port,
    siteHost: site.host.toLowerCase(),
    servername: net.isIP(hostname) ? undefined : hostname,
    httpPort: Number.isInteger(opts.httpPort) ? opts.httpPort : 80,
    trust,
    userAgent: `${TOOL_NAME}/${opts.version || toolVersion()}`,
    timeoutMs: opts.timeoutMs || REQUEST_TIMEOUT_MS,
    deadline: startMs + (opts.totalTimeoutMs || TOTAL_TIMEOUT_MS),
    maxRequests: opts.maxRequests || MAX_REQUESTS,
    used: 0,
    now: nowFn,
    startMs,
    // Operator extra header: attached only to https requests, which always go to ctx.hostname/ctx.site.host.
    extraHeader: opts.extraHeader && typeof opts.extraHeader.name === 'string' && typeof opts.extraHeader.value === 'string'
      ? { name: opts.extraHeader.name.toLowerCase(), value: opts.extraHeader.value } : null,
    log: []
  };
}

/** Reserves one network operation; returns the time budget for it or throws a budget error. */
function reserve(ctx) {
  if (ctx.used >= ctx.maxRequests) throw Object.assign(new Error(`request budget of ${ctx.maxRequests} exhausted`), { code: 'LIVE_BUDGET' });
  const left = ctx.deadline - ctx.now();
  if (left <= 0) throw Object.assign(new Error('total live-probe deadline reached'), { code: 'LIVE_DEADLINE' });
  ctx.used++;
  return Math.min(ctx.timeoutMs, left);
}

function certFacts(cert) {
  if (!cert || typeof cert !== 'object' || !cert.subject) return null;
  const name = (o) => (o && typeof o === 'object') ? Object.entries(o).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join('+') : v}`).join(', ') : String(o || '');
  let chain = 0;
  const seen = new Set();
  for (let c = cert; c && c.fingerprint256 && !seen.has(c.fingerprint256); c = c.issuerCertificate) { seen.add(c.fingerprint256); chain++; }
  return {
    subject: name(cert.subject),
    issuer: name(cert.issuer),
    subjectaltname: cert.subjectaltname || null,
    valid_from: cert.valid_from || null,
    valid_to: cert.valid_to || null,
    serial_number: cert.serialNumber || null,
    fingerprint_sha256: cert.fingerprint256 || null,
    chain_length: chain
  };
}

const SIG_ALG_OIDS = Object.freeze({
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448'
});

/** Reads the outer signatureAlgorithm OID of a DER X.509 certificate (Certificate ::= SEQUENCE {tbs, sigAlg, sig}). */
function signatureAlgorithmOf(der) {
  try {
    const len = (buf, off) => {
      const b = buf[off];
      if (b < 0x80) return [b, off + 1];
      const n = b & 0x7f;
      if (n < 1 || n > 4) throw new Error('bad DER length');
      let v = 0;
      for (let i = 0; i < n; i++) v = (v * 256) + buf[off + 1 + i];
      return [v, off + 1 + n];
    };
    if (!Buffer.isBuffer(der) || der[0] !== 0x30) return null;
    let [, off] = len(der, 1);                 // into Certificate
    if (der[off] !== 0x30) return null;
    const [tbsLen, tbsBody] = len(der, off + 1);
    off = tbsBody + tbsLen;                    // skip tbsCertificate
    if (der[off] !== 0x30) return null;
    const [, algBody] = len(der, off + 1);
    if (der[algBody] !== 0x06) return null;
    const [oidLen, oidBody] = len(der, algBody + 1);
    const bytes = der.subarray(oidBody, oidBody + oidLen);
    const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
    let v = 0;
    for (let i = 1; i < bytes.length; i++) { v = (v * 128) + (bytes[i] & 0x7f); if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; } }
    const oid = parts.join('.');
    return { oid, name: SIG_ALG_OIDS[oid] || null };
  } catch (e) { return null; }
}

/**
 * Revocation pointers of one certificate, as evidence only (no OCSP/CRL request is ever made):
 * OCSP responder URLs from Authority Information Access and the first URIs of the CRL Distribution
 * Points extension (OID 2.5.29.31), read from the DER without a full ASN.1 parser.
 */
function revocationFacts(c) {
  const ocsp = [];
  const ia = c && c.infoAccess;
  if (ia && typeof ia === 'object') for (const [k, v] of Object.entries(ia)) if (/^OCSP\b/i.test(k)) for (const u of [].concat(v)) if (ocsp.length < 3) ocsp.push(String(u).slice(0, 200));
  const crl = [];
  const der = c && c.raw;
  if (Buffer.isBuffer(der)) {
    const at = der.indexOf(Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x1f]));
    if (at !== -1) {
      const win = der.subarray(at, Math.min(der.length, at + 600));
      for (let i = 0; i + 1 < win.length && crl.length < 3; i++) {
        if (win[i] !== 0x86) continue; // [6] IMPLICIT IA5String uniformResourceIdentifier
        const len = win[i + 1];
        if (len < 8 || len > 0x7f || i + 2 + len > win.length) continue;
        const s = win.subarray(i + 2, i + 2 + len).toString('latin1');
        if (/^(https?|ldap):\/\/[\x21-\x7e]+$/i.test(s)) { crl.push(s.slice(0, 200)); i += 1 + len; }
      }
    }
  }
  return { has_ocsp_url: ocsp.length > 0, ocsp_urls: ocsp, has_crl_url: crl.length > 0, crl_urls: crl };
}

/** Per-certificate facts of the presented chain (leaf first): key type/size, signature algorithm, validity, SPKI pin. */
function chainFacts(cert) {
  const out = [];
  const seen = new Set();
  for (let c = cert; c && c.fingerprint256 && !seen.has(c.fingerprint256) && out.length < 10; c = c.issuerCertificate) {
    seen.add(c.fingerprint256);
    let keyType = null; let keyBits = c.bits || null; let curve = c.asn1Curve || c.nistCurve || null; let spki = null;
    try {
      const x = new crypto.X509Certificate(c.raw);
      const pk = x.publicKey;
      keyType = pk.asymmetricKeyType || null;
      const d = pk.asymmetricKeyDetails || {};
      if (d.modulusLength) keyBits = d.modulusLength;
      if (d.namedCurve) curve = d.namedCurve;
      spki = crypto.createHash('sha256').update(pk.export({ type: 'spki', format: 'der' })).digest('base64');
    } catch (e) { /* facts stay partial */ }
    const sig = c.raw ? signatureAlgorithmOf(c.raw) : null;
    out.push({
      subject: certFacts(c).subject, issuer: certFacts(c).issuer, valid_from: c.valid_from || null, valid_to: c.valid_to || null,
      fingerprint_sha256: c.fingerprint256, serial_number: c.serialNumber || null, key_type: keyType, key_bits: keyBits, key_curve: curve,
      spki_sha256: spki, signature_algorithm: sig ? (sig.name || sig.oid) : null, self_signed: c.issuerCertificate === c || (c.issuerCertificate && c.issuerCertificate.fingerprint256 === c.fingerprint256) || false,
      subjectaltname: c.subjectaltname || null, revocation: revocationFacts(c)
    });
  }
  return out;
}

/** One TLS handshake (SNI, ALPN h2/http1.1). No application data is sent. */
function tlsHandshake(ctx, { verify }) {
  return new Promise((resolve) => {
    let budget;
    const started = new Date(ctx.now()).toISOString();
    const t0 = Date.now();
    try { budget = reserve(ctx); } catch (e) { resolve({ ok: false, error: errorRecord(e), started_at: started }); return; }
    let done = false;
    const finish = (res) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch (e) { /* ignore */ }
      const entry = { kind: 'tls-handshake', verify, host: ctx.hostname, port: ctx.port, servername: ctx.servername || null, started_at: started, duration_ms: Date.now() - t0, ...res };
      ctx.log.push(entry);
      resolve(entry);
    };
    const socket = tls.connect({
      host: ctx.hostname,
      port: ctx.port,
      servername: ctx.servername,
      ALPNProtocols: ['h2', 'http/1.1'],
      minVersion: 'TLSv1.2',
      rejectUnauthorized: verify,
      ...(ctx.trust ? { ca: ctx.trust } : {})
    });
    const timer = setTimeout(() => finish({ ok: false, error: errorRecord(Object.assign(new Error(`TLS handshake timed out after ${budget} ms`), { code: 'LIVE_TIMEOUT' })) }), budget);
    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate(true);
      const cipher = socket.getCipher() || {};
      let identityError = null;
      if (ctx.servername) {
        const idErr = tls.checkServerIdentity(ctx.servername, cert);
        if (idErr) identityError = errorRecord(idErr);
      }
      finish({
        ok: true,
        authorized: socket.authorized === true,
        authorization_error: socket.authorizationError ? String(socket.authorizationError) : null,
        identity_error: identityError,
        protocol: socket.getProtocol(),
        cipher: cipher.standardName || cipher.name || null,
        alpn: socket.alpnProtocol || null,
        certificate: certFacts(cert),
        ...(ctx.detailedChain ? { peer_chain: chainFacts(cert) } : {})
      });
    });
    socket.once('error', (err) => finish({ ok: false, error: errorRecord(err) }));
  });
}

function redactHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (k === 'set-cookie') {
      out[k] = (Array.isArray(v) ? v : [v]).map(c => `${String(c).split('=')[0].trim()}=<redacted>`);
    } else out[k] = v;
  }
  return out;
}

/** All values of one header, in order (rawHeaders keeps repeated headers separate). */
function headerValues(resp, name) {
  const out = [];
  const raw = resp.raw_headers || [];
  for (let i = 0; i + 1 < raw.length; i += 2) if (String(raw[i]).toLowerCase() === name) out.push(String(raw[i + 1]).trim());
  return out;
}

function decodeBody(raw, encoding) {
  const enc = String(encoding || '').trim().toLowerCase();
  const opts = { maxOutputLength: MAX_DECODED_BYTES };
  if (enc === '' || enc === 'identity') return raw;
  if (enc === 'br') return zlib.brotliDecompressSync(raw, { ...opts, finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH });
  if (enc === 'gzip' || enc === 'x-gzip') return zlib.gunzipSync(raw, { ...opts, finishFlush: zlib.constants.Z_SYNC_FLUSH });
  if (enc === 'deflate') return zlib.inflateSync(raw, { ...opts, finishFlush: zlib.constants.Z_SYNC_FLUSH });
  throw new Error(`unsupported content-encoding "${enc}"`);
}

/**
 * One GET request. Never follows redirects, never sends cookies or credentials.
 * Resolves (never rejects) with a log entry; `body` (decoded Buffer) is kept off the log.
 */
function fetchOnce(ctx, { scheme, path, label, accept }) {
  return new Promise((resolve) => {
    const url = `${scheme}://${scheme === 'http' ? (ctx.httpPort === 80 ? ctx.site.hostname : `${ctx.site.hostname}:${ctx.httpPort}`) : ctx.site.host}${path}`;
    const started = new Date(ctx.now()).toISOString();
    const t0 = Date.now();
    let budget;
    try { budget = reserve(ctx); } catch (e) {
      const entry = { kind: 'http', label, method: 'GET', url, started_at: started, duration_ms: 0, error: errorRecord(e) };
      ctx.log.push(entry);
      resolve({ entry, body: null });
      return;
    }
    const mod = scheme === 'https' ? https : http;
    const options = {
      method: 'GET',
      host: ctx.hostname,
      port: scheme === 'https' ? ctx.port : ctx.httpPort,
      path,
      agent: false,
      headers: {
        Host: scheme === 'https' ? ctx.site.host : (ctx.httpPort === 80 ? ctx.site.hostname : `${ctx.site.hostname}:${ctx.httpPort}`),
        'User-Agent': ctx.userAgent,
        Accept: accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Encoding': 'br, gzip',
        Connection: 'close'
      }
    };
    if (scheme === 'https' && ctx.extraHeader) {
      // Exact audited host only: this request connects to ctx.hostname:ctx.port with Host ctx.site.host;
      // never over plain http, and off-host redirects are never followed (inspectLocation).
      options.headers[ctx.extraHeader.name] = ctx.extraHeader.value;
    }
    if (scheme === 'https') {
      Object.assign(options, { servername: ctx.servername, rejectUnauthorized: true, minVersion: 'TLSv1.2', ...(ctx.trust ? { ca: ctx.trust } : {}) });
    }
    let done = false;
    let req;
    const finish = (entry, body) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { if (req) req.destroy(); } catch (e) { /* ignore */ }
      const full = { kind: 'http', label, method: 'GET', url, started_at: started, duration_ms: Date.now() - t0, ...entry };
      ctx.log.push(full);
      resolve({ entry: full, body });
    };
    const timer = setTimeout(() => finish({ error: errorRecord(Object.assign(new Error(`request timed out after ${budget} ms`), { code: 'LIVE_TIMEOUT' })) }, null), budget);
    try {
      req = mod.request(options, (res) => {
        const chunks = [];
        let size = 0;
        let truncated = false;
        res.on('data', (c) => {
          if (truncated) return;
          size += c.length;
          if (size > MAX_BODY_BYTES) { truncated = true; chunks.push(c.subarray(0, c.length - (size - MAX_BODY_BYTES))); res.destroy(); complete(); return; }
          chunks.push(c);
        });
        const complete = () => {
          const raw = Buffer.concat(chunks);
          const encoding = res.headers['content-encoding'] || null;
          let body = null;
          let decodeError = null;
          try { body = decodeBody(raw, encoding); } catch (e) { decodeError = String(e.message).slice(0, 200); }
          finish({
            status: res.statusCode,
            http_version: res.httpVersion,
            headers: redactHeaders(res.headers),
            raw_headers: res.rawHeaders.map((h, i, arr) => (i % 2 === 1 && String(arr[i - 1]).toLowerCase() === 'set-cookie') ? `${String(h).split('=')[0].trim()}=<redacted>` : h),
            ...(res.headers['set-cookie'] ? { set_cookie_attributes: (Array.isArray(res.headers['set-cookie']) ? res.headers['set-cookie'] : [res.headers['set-cookie']])
              .map(c => ({ name: String(c).split('=')[0].trim(), attributes: String(c).split(';').slice(1).map(a => a.trim()).filter(Boolean).slice(0, 20) })) } : {}),
            body_bytes: raw.length,
            body_sha256: crypto.createHash('sha256').update(raw).digest('hex'),
            decoded_bytes: body ? body.length : null,
            body_truncated: truncated,
            decode_error: decodeError
          }, body);
        };
        res.on('end', complete);
        res.on('error', (err) => finish({ status: res.statusCode, error: errorRecord(err) }, null));
      });
      req.on('error', (err) => finish({ error: errorRecord(err) }, null));
      req.end();
    } catch (err) {
      finish({ error: errorRecord(err) }, null);
    }
  });
}

/** Resolves a Location against a request URL and says whether it stays on https://same-host. */
function inspectLocation(ctx, fromUrl, location) {
  if (typeof location !== 'string' || location === '') return { ok: false, reason: 'redirect without a Location header' };
  let u;
  try { u = new URL(location, fromUrl); } catch (e) { return { ok: false, reason: `unparseable Location "${location.slice(0, 200)}"` }; }
  const host = u.host.toLowerCase();
  if (u.protocol !== 'https:') return { ok: false, url: u.href, reason: `Location ${u.href} is not https` };
  if (host !== ctx.siteHost) return { ok: false, url: u.href, cross_host: true, reason: `Location ${u.href} leaves the audited host ${ctx.siteHost}` };
  return { ok: true, url: u.href, path: u.pathname + u.search };
}

/** GET an https page, following at most MAX_REDIRECT_HOPS same-host https redirects (each inspected). */
async function fetchPage(ctx, path, label, accept) {
  const hops = [];
  let current = path;
  for (let i = 0; i <= MAX_REDIRECT_HOPS; i++) {
    const r = await fetchOnce(ctx, { scheme: 'https', path: current, label: i === 0 ? label : `${label} (redirect hop ${i})`, accept });
    const e = r.entry;
    if (e.error) return { ...r, hops, path: current };
    if (e.status >= 300 && e.status < 400) {
      const loc = inspectLocation(ctx, e.url, e.headers.location);
      hops.push({ from: e.url, status: e.status, location: e.headers.location || null, ok: loc.ok, reason: loc.reason || null });
      if (!loc.ok) return { ...r, hops, path: current, redirect_blocked: loc };
      current = loc.path;
      continue;
    }
    return { ...r, hops, path: current };
  }
  return { entry: null, body: null, hops, path: current, redirect_loop: true };
}

// =============================================================================
// Control results
// =============================================================================

function base(status, details, extra = {}) {
  return { status, type: 'runtime', evidence_kind: EVIDENCE_KIND, source_tool: TOOL_NAME, details, findings: [], ...extra };
}
const pass = (details, extra) => base('PASS', details, extra);
const fail = (details, findings, extra) => base('FAIL', details, { findings: findings || [], ...extra });
/** inconclusive: the live probe saw nothing decisive; it only fills a control nobody else evaluated. */
const unexecuted = (details, extra = {}) => ({ ...base('UNEXECUTED', details, extra), unexecuted: true });

// -----------------------------------------------------------------------------

function evaluateTls(ctx, hs, rawHs) {
  if (!hs.ok) {
    if (hs.error.class === 'tls') {
      const facts = rawHs && rawHs.ok ? rawHs.certificate : null;
      return fail(`TLS handshake to ${ctx.siteHost} with certificate verification failed: ${hs.error.code} (${hs.error.message}).` +
        (facts ? ` Unverified certificate: subject ${facts.subject}; issuer ${facts.issuer}; valid to ${facts.valid_to}; SHA-256 ${facts.fingerprint_sha256}.` : ''),
      [{ rule: 'tls-chain', reason: hs.error.code }], { tls: facts ? { unverified_certificate: facts, protocol: rawHs.protocol, cipher: rawHs.cipher } : null });
    }
    return unexecuted(`TLS handshake to ${ctx.siteHost} could not be performed (${hs.error.code}: ${hs.error.message}); TLS cannot be judged.`);
  }
  const c = hs.certificate || {};
  const facts = { subject: c.subject, issuer: c.issuer, valid_to: c.valid_to, protocol: hs.protocol, cipher: hs.cipher, fingerprint_sha256: c.fingerprint_sha256 };
  const problems = [];
  if (!hs.authorized) problems.push(`certificate chain not authorized (${hs.authorization_error || 'unknown'})`);
  if (hs.identity_error) problems.push(`hostname mismatch (${hs.identity_error.message})`);
  if (!['TLSv1.2', 'TLSv1.3'].includes(hs.protocol)) problems.push(`protocol ${hs.protocol} is below TLSv1.2`);
  const validTo = Date.parse(c.valid_to);
  const validFrom = Date.parse(c.valid_from);
  const nowMs = ctx.now();
  if (!Number.isFinite(validTo)) problems.push('certificate validTo is unreadable');
  else {
    const daysLeft = (validTo - nowMs) / 86400000;
    facts.days_left = Math.floor(daysLeft * 10) / 10;
    if (daysLeft < CERT_MIN_DAYS_LEFT) problems.push(`certificate expires in ${facts.days_left} days (< ${CERT_MIN_DAYS_LEFT})`);
  }
  if (Number.isFinite(validFrom) && validFrom > nowMs) problems.push('certificate is not yet valid');
  const summary = `subject ${facts.subject}; issuer ${facts.issuer}; valid to ${facts.valid_to}; ${facts.protocol} ${facts.cipher}; SHA-256 ${facts.fingerprint_sha256}`;
  if (problems.length) return fail(`TLS of ${ctx.siteHost} is not acceptable: ${problems.join('; ')} (${summary}).`, problems.map(p => ({ rule: 'tls', reason: p })), { tls: facts });
  return pass(`TLS of ${ctx.siteHost}: chain validates against the trust store${ctx.trust ? ' (default trust + operator --live-ca)' : ''}, hostname matches, ${facts.protocol}, ${facts.days_left} days until expiry (${summary}).`, { tls: facts });
}

function evaluatePlainHttp(ctx, r) {
  const e = r.entry;
  if (e.error) {
    return unexecuted(`GET ${e.url} could not be performed (${e.error.code}: ${e.error.message}); HTTP->HTTPS redirection cannot be observed (a closed port 80 may be CI egress filtering, so it is not treated as proof).`);
  }
  if (e.status >= 300 && e.status < 400) {
    const loc = inspectLocation(ctx, e.url, e.headers.location);
    if (!loc.ok) return fail(`GET ${e.url} answered ${e.status} but ${loc.reason}; HTTP must redirect to https://${ctx.siteHost}.`, [{ rule: 'https-redirect', status: e.status, location: e.headers.location || null, reason: loc.reason }]);
    if (e.status === 301 || e.status === 308) return pass(`GET ${e.url} answered a permanent ${e.status} redirect to ${loc.url}.`);
    return fail(`GET ${e.url} answered a TEMPORARY ${e.status} redirect to ${loc.url}; the registry requires a strict 301/308 permanent redirect.`, [{ rule: 'https-redirect', status: e.status, location: loc.url, reason: 'temporary redirect' }]);
  }
  if (e.status >= 200 && e.status < 300) {
    return fail(`GET ${e.url} answered ${e.status} with content over plaintext HTTP instead of redirecting to HTTPS (plaintext fallback).`, [{ rule: 'https-redirect', status: e.status, reason: 'plaintext 2xx' }], { plaintext_served: true });
  }
  return fail(`GET ${e.url} answered ${e.status} instead of a 301/308 redirect to https://${ctx.siteHost}.`, [{ rule: 'https-redirect', status: e.status, reason: 'no redirect' }]);
}

function metaCsp(body, entry) {
  if (!body || !/html/i.test(String(entry.headers['content-type'] || ''))) return [];
  const html = body.toString('utf8');
  const out = [];
  const re = /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const c = /\bcontent\s*=\s*("([^"]*)"|'([^']*)')/i.exec(m[0]);
    if (c) out.push((c[2] !== undefined ? c[2] : c[3]).replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
  }
  return out;
}

const NONCE_RE = /'nonce-([^']+)'/gi;
function noncesOf(policy) { const out = []; let m; NONCE_RE.lastIndex = 0; while ((m = NONCE_RE.exec(policy)) !== null) out.push(m[1]); return out; }
/** A per-response nonce acts like a hash allow-list; swap it in so the shared validator judges the rest. */
function withoutNonces(policy) { return policy.replace(/'nonce-[^']+'/gi, "'sha256-castle-live-nonce'"); }

function evaluatePageCsp(page, nonceCounts) {
  const headerPolicies = headerValues(page.entry, 'content-security-policy');
  const policies = headerPolicies.length ? headerPolicies.map(v => ({ v, via: 'header' })) : metaCsp(page.body, page.entry).map(v => ({ v, via: 'meta' }));
  if (!policies.length) return { ok: false, reason: 'no Content-Security-Policy header (and no <meta> CSP)' };
  const reasons = [];
  for (const p of policies) {
    const nonces = noncesOf(p.v);
    if (nonces.some(n => (nonceCounts.get(n) || 0) > 1)) { reasons.push(`${p.via} CSP reuses the same nonce across responses (static, replayable nonce)`); continue; }
    const res = validateCsp(nonces.length ? withoutNonces(p.v) : p.v);
    if (res.ok) return { ok: true, reason: `${p.via} CSP: ${res.reason}${nonces.length ? ' (per-response nonce)' : ''}` };
    reasons.push(`${p.via} CSP: ${res.reason}`);
  }
  return { ok: false, reason: reasons.join('; ') };
}

function evaluatePageFrame(page) {
  const xfo = headerValues(page.entry, 'x-frame-options');
  const cspHeaders = headerValues(page.entry, 'content-security-policy');
  const fa = cspHeaders.map(v => parseCsp(v)['frame-ancestors']).filter(Boolean);
  for (const list of fa) {
    const v = validateFrameAncestors(list);
    if (!v.ok) return v; // CSP frame-ancestors supersedes X-Frame-Options
  }
  if (fa.length) return validateFrameAncestors(fa[0]);
  if (!xfo.length) return { ok: false, reason: 'neither X-Frame-Options nor CSP frame-ancestors is sent' };
  const bad = xfo.map(validateXfo).find(v => !v.ok);
  if (bad) return bad;
  if (new Set(xfo.map(v => v.toUpperCase())).size > 1) return { ok: false, reason: `conflicting X-Frame-Options values (${xfo.join(' / ')}) are ignored by browsers` };
  return validateXfo(xfo[0]);
}

function headerCheck(name, validator, { first = false, join = null } = {}) {
  return (page) => {
    const vals = headerValues(page.entry, name);
    if (!vals.length) return { ok: false, reason: `${name} is not sent` };
    if (join) return validator(vals.join(join));
    if (first) return validator(vals[0]);
    for (const v of vals) { const r = validator(v); if (!r.ok) return r; }
    return validator(vals[0]);
  };
}

function aggregatePages(pages, label, check) {
  const results = pages.map(p => ({ url: p.entry.url, ...check(p) }));
  const bad = results.filter(r => !r.ok);
  if (bad.length) return fail(`Live ${label} check failed on ${bad.length}/${results.length} page(s): ${bad.map(b => `${b.url}: ${b.reason}`).join('; ')}.`, bad.map(b => ({ url: b.url, reason: b.reason })), { pages: results });
  return pass(`Live ${label} valid on all ${results.length} observed page(s): ${results.map(r => `${r.url}: ${r.reason}`).join('; ')}.`, { pages: results });
}

function evaluateVersionDisclosure(responses) {
  const findings = [];
  for (const e of responses) {
    for (const v of headerValues(e, 'x-powered-by')) findings.push({ url: e.url, header: 'X-Powered-By', value: v });
    for (const v of headerValues(e, 'server')) if (/\d/.test(v)) findings.push({ url: e.url, header: 'Server', value: v });
    for (const h of ['x-aspnet-version', 'x-aspnetmvc-version']) for (const v of headerValues(e, h)) findings.push({ url: e.url, header: h, value: v });
    for (const v of headerValues(e, 'x-generator')) if (/\d/.test(v)) findings.push({ url: e.url, header: 'X-Generator', value: v });
  }
  if (findings.length) return fail(`Live responses disclose server software: ${findings.slice(0, 10).map(f => `${f.url} ${f.header}: ${f.value}`).join('; ')}.`, findings);
  return pass(`No X-Powered-By, versioned Server/X-Generator or ASP.NET version header in ${responses.length} live response(s).`);
}

function evaluateCache(htmlPages, assets) {
  const findings = [];
  for (const p of htmlPages) {
    const d = cacheDirectives(headerValues(p.entry, 'cache-control').join(','));
    if (d.immutable) findings.push({ url: p.entry.url, reason: `HTML served with "${headerValues(p.entry, 'cache-control').join(', ')}" (immutable HTML never revalidates)` });
  }
  for (const a of assets) {
    const cc = headerValues(a.entry, 'cache-control').join(',');
    const d = cacheDirectives(cc);
    if (!(d.immutable && parseInt(d['max-age'], 10) >= LONG_CACHE_MIN_MAX_AGE)) {
      findings.push({ url: a.entry.url, reason: `fingerprinted asset served with "${cc || '(no Cache-Control)'}" (expected max-age>=${LONG_CACHE_MIN_MAX_AGE}, immutable)` });
    }
  }
  if (findings.length) return fail(`Live caching is wrong: ${findings.map(f => `${f.url}: ${f.reason}`).join('; ')}.`, findings);
  if (!assets.length) {
    return unexecuted(`No fingerprinted same-origin asset was found in the observed HTML, so long-lived immutable asset caching could not be observed (no HTML page is cached as immutable).`, { live_inconclusive: true });
  }
  return pass(`Fingerprinted assets are cached long and immutable (${assets.map(a => `${a.entry.url}: ${headerValues(a.entry, 'cache-control').join(', ')}`).join('; ')}) and no observed HTML is immutable.`);
}

function evaluateCompression(resources) {
  const eligible = resources.filter(r => r.body && COMPRESSIBLE_TYPE.test(String(r.entry.headers['content-type'] || '')) && r.body.length >= COMPRESSION_MIN_BYTES);
  if (!eligible.length) return unexecuted(`No compressible text response of at least ${COMPRESSION_MIN_BYTES} bytes was observed, so text compression could not be judged.`, { live_inconclusive: true });
  const bad = eligible.filter(r => !['br', 'gzip'].includes(String(r.entry.headers['content-encoding'] || '').trim().toLowerCase()));
  if (bad.length) {
    return fail(`Compressible text served without Brotli/Gzip although the request advertised "Accept-Encoding: br, gzip": ${bad.map(r => `${r.entry.url} (${r.body.length} bytes, Content-Encoding ${r.entry.headers['content-encoding'] || 'none'})`).join('; ')}.`,
      bad.map(r => ({ url: r.entry.url, bytes: r.body.length, content_encoding: r.entry.headers['content-encoding'] || null })));
  }
  return pass(`All ${eligible.length} compressible text response(s) >= ${COMPRESSION_MIN_BYTES} bytes were compressed (${eligible.map(r => `${r.entry.url}: ${r.entry.headers['content-encoding']}`).join('; ')}).`);
}

function evaluateTransport(hs, homeEntry) {
  if (hs.alpn === 'h2') return pass(`ALPN negotiated h2 (HTTP/2) with ${hs.protocol}.`);
  const altSvc = homeEntry ? headerValues(homeEntry, 'alt-svc').join(', ') : '';
  if (/\bh3(-\d+)?=/.test(altSvc)) return unexecuted(`ALPN negotiated ${hs.alpn || 'no protocol (HTTP/1.1)'}; Alt-Svc advertises HTTP/3 ("${altSvc.slice(0, 200)}"), which this sensor cannot verify.`);
  return fail(`The server negotiated ${hs.alpn || 'no ALPN protocol (HTTP/1.1 only)'} when offered h2 and http/1.1; neither HTTP/2 nor an HTTP/3 Alt-Svc was observed.`, [{ rule: 'alpn', alpn: hs.alpn || null }]);
}

function scanStack(text) {
  for (const [rule, re] of STACK_PATTERNS) {
    const m = re.exec(text);
    if (m) {
      const start = Math.max(0, m.index - 60);
      return { rule, snippet: text.slice(start, m.index + m[0].length + 60).replace(/\s+/g, ' ').slice(0, 240) };
    }
  }
  return null;
}

function evaluateErrorLeak(probes) {
  const usable = probes.filter(p => p.entry && !p.entry.error);
  if (!usable.length) {
    const err = probes.map(p => p.entry && p.entry.error ? `${p.entry.url}: ${p.entry.error.code}` : 'not executed').join('; ');
    return unexecuted(`The non-existent-path probes could not be performed (${err}); error-response leakage cannot be judged.`);
  }
  const findings = [];
  const warnings = [];
  for (const p of usable) {
    const e = p.entry;
    for (const h of DEBUG_HEADERS) for (const v of headerValues(e, h)) findings.push({ url: e.url, status: e.status, rule: 'debug-header', snippet: `${h}: ${v}`.slice(0, 240) });
    if (e.decode_error) warnings.push(`${e.url}: body could not be decoded (${e.decode_error})`);
    const hit = p.body ? scanStack(p.body.toString('utf8')) : null;
    if (hit) findings.push({ url: e.url, status: e.status, rule: hit.rule, snippet: hit.snippet });
    if (e.status >= 200 && e.status < 300) warnings.push(`${e.url} answered ${e.status} (soft 404)`);
    else if (e.status >= 500) warnings.push(`${e.url} answered ${e.status} for a non-existent path`);
    else if (e.status !== 404 && e.status !== 410) warnings.push(`${e.url} answered ${e.status} instead of 404`);
  }
  if (findings.length) {
    return fail(`Error responses leak stack traces or debug data: ${findings.map(f => `${f.url} (${f.status}) ${f.rule}: "${f.snippet}"`).join('; ')}.`, findings, { warnings });
  }
  if (usable.length < probes.length) {
    return unexecuted(`Only ${usable.length}/${probes.length} non-existent-path probe(s) answered; leakage cannot be excluded.`, { warnings });
  }
  return pass(`${usable.length} requests for random non-existent paths answered ${usable.map(p => p.entry.status).join(', ')} with no stack trace, debug dump or debug header${warnings.length ? `. Warnings: ${warnings.join('; ')}` : ''}.`, { warnings });
}

// =============================================================================
// Sitemap & asset discovery
// =============================================================================

function locsOf(body) {
  const out = [];
  const re = /<loc>\s*([^<\s][^<]*?)\s*<\/loc>/gi;
  let m;
  const text = body.toString('utf8');
  while ((m = re.exec(text)) !== null && out.length < 5000) out.push(m[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'"));
  return out;
}

function sameOriginPath(ctx, href) {
  let u;
  try { u = new URL(href, ctx.site.href); } catch (e) { return null; }
  if (u.protocol !== 'https:' || u.host.toLowerCase() !== ctx.siteHost) return null;
  return u.pathname + u.search;
}

async function discoverSitemapPaths(ctx, homePath, notes) {
  for (const name of ['/sitemap.xml', '/sitemap-index.xml']) {
    const r = await fetchPage(ctx, name, `sitemap ${name}`, 'application/xml,text/xml;q=0.9,*/*;q=0.1');
    if (!r.entry || r.entry.error || r.entry.status !== 200 || !r.body) continue;
    const text = r.body.toString('utf8');
    let locs = locsOf(r.body);
    if (/<sitemapindex\b/i.test(text)) {
      const child = locs.map(l => sameOriginPath(ctx, l)).find(Boolean);
      if (!child) { notes.push(`${name} is a sitemap index without a same-origin child sitemap.`); return []; }
      const c = await fetchPage(ctx, child, `sitemap ${child}`, 'application/xml,text/xml;q=0.9,*/*;q=0.1');
      if (!c.entry || c.entry.error || c.entry.status !== 200 || !c.body) { notes.push(`child sitemap ${child} could not be read.`); return []; }
      locs = locsOf(c.body);
    }
    const paths = [];
    for (const l of locs) {
      const p = sameOriginPath(ctx, l);
      if (!p) continue;
      if (p === homePath || paths.includes(p)) continue;
      paths.push(p);
      if (paths.length >= MAX_EXTRA_PATHS) break;
    }
    notes.push(`${paths.length} same-origin page(s) taken from ${name}.`);
    return paths;
  }
  notes.push('No readable sitemap.xml or sitemap-index.xml; only the home page was observed.');
  return [];
}

function discoverAssets(ctx, pages) {
  const out = [];
  for (const p of pages) {
    if (!p.body || !/html/i.test(String(p.entry.headers['content-type'] || ''))) continue;
    const html = p.body.toString('utf8');
    const re = /<(?:script\b[^>]*\bsrc|link\b[^>]*\bhref)\s*=\s*["']([^"'<>\s]+)["'][^>]*>/gi;
    let m;
    while ((m = re.exec(html)) !== null) {
      if (/^<link/i.test(m[0]) && !/\brel\s*=\s*["']?(stylesheet|modulepreload|preload)/i.test(m[0])) continue;
      let abs;
      try { abs = new URL(m[1], p.entry.url).href; } catch (e) { continue; }
      const path = sameOriginPath(ctx, abs);
      if (!path || !FINGERPRINTED_ASSET.test(path.split('?')[0]) || out.includes(path)) continue;
      out.push(path);
      if (out.length >= MAX_ASSET_PROBES) return out;
    }
  }
  return out;
}

// =============================================================================
// Probe
// =============================================================================

/**
 * Observes the deployed site. Never throws for network conditions (they become UNEXECUTED).
 * @param {{siteUrl: string, paths?: string[], ca?: Object|null, version?: string, timeoutMs?: number,
 *          totalTimeoutMs?: number, maxRequests?: number, httpPort?: number, now?: Function}} opts
 */
async function runLiveSiteProbe(opts) {
  const ctx = makeContext(opts);
  const observedAt = new Date(ctx.startMs).toISOString();
  const notes = [];
  const controls = {};
  const homePath = (ctx.site.pathname || '/') + (ctx.site.search || '');

  // 1. TLS (SEC-01.1, PER-04.4)
  const hs = await tlsHandshake(ctx, { verify: true });
  let rawHs = null;
  if (!hs.ok && hs.error.class === 'tls') rawHs = await tlsHandshake(ctx, { verify: false }); // facts only; no HTTP is sent
  controls['SEC-01.1'] = evaluateTls(ctx, hs, rawHs);
  const tlsTrusted = hs.ok && controls['SEC-01.1'].status === 'PASS';

  // 2. Plain HTTP (SEC-01.2)
  const plain = await fetchOnce(ctx, { scheme: 'http', path: homePath, label: 'plain-http home' });
  controls['SEC-01.2'] = evaluatePlainHttp(ctx, plain);

  // 3. Pages over https (only when the endpoint's identity validated)
  const pages = [];
  const allResponses = [];
  const assets = [];
  const errorProbes = [];
  if (!tlsTrusted) {
    const why = hs.ok ? `the TLS endpoint is not acceptable (${controls['SEC-01.1'].details})` : `the TLS handshake failed (${hs.error.code}: ${hs.error.message})`;
    for (const id of HEADER_CONTROLS.concat(['SEC-05.2', 'PER-04.4'])) {
      controls[id] = unexecuted(`No live header evidence: ${why}; responses from an endpoint whose identity did not validate prove nothing about the site.`);
    }
  } else {
    const home = await fetchPage(ctx, homePath, 'home');
    let homeEntry = home.entry && !home.entry.error ? home.entry : null;
    if (home.redirect_blocked) {
      if (home.redirect_blocked.cross_host || /not https/.test(home.redirect_blocked.reason || '')) {
        controls['SEC-01.2'] = fail(`${controls['SEC-01.2'].status === 'PASS' ? controls['SEC-01.2'].details + ' But ' : ''}https://${ctx.siteHost}${homePath} redirects away: ${home.redirect_blocked.reason}.`,
          [{ rule: 'https-redirect', reason: home.redirect_blocked.reason }]);
      }
      notes.push(`Home page redirect not followed: ${home.redirect_blocked.reason}. Pass the canonical host as --site-url.`);
    }
    if (homeEntry) allResponses.push(homeEntry);
    if (homeEntry && homeEntry.status >= 200 && homeEntry.status < 300 && !home.redirect_blocked) pages.push({ entry: homeEntry, body: home.body });

    if (pages.length === 0) {
      const why = home.entry && home.entry.error ? `${home.entry.error.code}: ${home.entry.error.message}` : (home.redirect_blocked ? home.redirect_blocked.reason : home.redirect_loop ? 'too many redirects' : `status ${home.entry && home.entry.status}`);
      for (const id of HEADER_CONTROLS) controls[id] = unexecuted(`The home page ${ctx.site.href} did not yield a 2xx same-host response (${why}); live header evidence is missing.`);
      if (homeEntry) controls['SEC-05.3'] = evaluateVersionDisclosure([homeEntry]);
    } else {
      const extra = opts.paths && opts.paths.length ? opts.paths.filter(p => p !== homePath).slice(0, MAX_EXTRA_PATHS) : await discoverSitemapPaths(ctx, homePath, notes);
      if (opts.paths && opts.paths.length) notes.push(`${extra.length} operator --live-path page(s) observed in addition to the home page.`);
      for (const p of extra) {
        const r = await fetchPage(ctx, p, `page ${p}`);
        if (r.entry && !r.entry.error) allResponses.push(r.entry);
        if (r.entry && !r.entry.error && r.entry.status >= 200 && r.entry.status < 300 && !r.redirect_blocked) pages.push({ entry: r.entry, body: r.body });
        else notes.push(`${p} not used for header checks (${r.entry && r.entry.error ? r.entry.error.code : r.redirect_blocked ? r.redirect_blocked.reason : `status ${r.entry && r.entry.status}`}).`);
      }

      // CSP nonces must differ per response; with a single nonce-bearing response, fetch home once more.
      const nonceCounts = new Map();
      const countNonces = (pg) => {
        const pols = headerValues(pg.entry, 'content-security-policy');
        const list = pols.length ? pols : metaCsp(pg.body, pg.entry);
        for (const n of new Set(list.flatMap(noncesOf))) nonceCounts.set(n, (nonceCounts.get(n) || 0) + 1);
      };
      pages.forEach(countNonces);
      const nonceResponses = pages.filter(pg => (headerValues(pg.entry, 'content-security-policy').concat(metaCsp(pg.body, pg.entry))).some(v => noncesOf(v).length));
      let nonceUnverified = false;
      if (nonceResponses.length === 1) {
        const again = await fetchPage(ctx, homePath, 'home (nonce freshness re-fetch)');
        if (again.entry && !again.entry.error && again.entry.status >= 200 && again.entry.status < 300) countNonces({ entry: again.entry, body: again.body });
        else nonceUnverified = true;
      }

      // 4. Assets (PER-05.1, PER-04.3)
      for (const a of discoverAssets(ctx, pages)) {
        const r = await fetchPage(ctx, a, `asset ${a}`, '*/*');
        if (r.entry && !r.entry.error) allResponses.push(r.entry);
        if (r.entry && !r.entry.error && r.entry.status === 200 && !r.redirect_blocked) assets.push({ entry: r.entry, body: r.body });
      }

      // 5. Random non-existent paths (SEC-05.2)
      for (let i = 0; i < NOT_FOUND_PROBES; i++) {
        const p = `/castle-gate-${crypto.randomBytes(8).toString('hex')}`;
        const r = await fetchOnce(ctx, { scheme: 'https', path: p, label: `not-found probe ${p}` });
        if (r.entry && !r.entry.error) allResponses.push(r.entry);
        errorProbes.push(r);
      }

      controls['SEC-02.1'] = aggregatePages(pages, 'Content-Security-Policy', (pg) => evaluatePageCsp(pg, nonceCounts));
      if (nonceUnverified && controls['SEC-02.1'].status === 'PASS') {
        controls['SEC-02.1'] = unexecuted(`${controls['SEC-02.1'].details} The CSP uses a nonce that appeared in a single response and the re-fetch failed, so per-response freshness could not be verified.`);
      }
      controls['SEC-02.2'] = aggregatePages(pages, 'Strict-Transport-Security', headerCheck('strict-transport-security', validateHsts, { first: true }));
      controls['SEC-02.3'] = aggregatePages(pages, 'framing protection', evaluatePageFrame);
      controls['SEC-02.4'] = aggregatePages(pages, 'X-Content-Type-Options', headerCheck('x-content-type-options', validateNosniff, { first: true }));
      controls['SEC-02.5'] = aggregatePages(pages, 'Referrer-Policy', headerCheck('referrer-policy', validateReferrerPolicy, { join: ',' }));
      controls['SEC-02.6'] = aggregatePages(pages, 'Permissions-Policy', headerCheck('permissions-policy', validatePermissionsPolicy, { join: ',' }));
      controls['SEC-05.3'] = evaluateVersionDisclosure(allResponses);
      controls['PER-05.1'] = evaluateCache(pages.filter(pg => /html/i.test(String(pg.entry.headers['content-type'] || ''))), assets);
      controls['PER-04.3'] = evaluateCompression(pages.concat(assets));
    }
    controls['SEC-05.2'] = errorProbes.length ? evaluateErrorLeak(errorProbes) : unexecuted('The non-existent-path probes were not run because the home page gave no usable response.');
    controls['PER-04.4'] = evaluateTransport(hs, homeEntry);
  }

  const finishedAt = new Date(ctx.now()).toISOString();
  const plaintextServed = controls['SEC-01.2'].plaintext_served === true;
  const secret = ctx.extraHeader ? ctx.extraHeader.value : null;
  if (secret) for (const id of Object.keys(controls)) controls[id] = redactSecret(controls[id], secret);
  let observation = {
    schema: LIVE_SCHEMA,
    tool: TOOL_NAME,
    tool_version: ctx.userAgent.split('/')[1],
    user_agent: ctx.userAgent,
    site_url: ctx.site.href,
    site_host: ctx.siteHost,
    observed_at: observedAt,
    finished_at: finishedAt,
    scope: SCOPE_STATEMENT,
    limits: { request_timeout_ms: ctx.timeoutMs, total_timeout_ms: ctx.deadline - ctx.startMs, max_requests: ctx.maxRequests, requests_used: ctx.used },
    trust: ctx.trust ? { default_trust_plus_operator_ca: true, operator_ca: opts.ca.certs.map(c => ({ subject: c.subject, fingerprint_sha256: c.fingerprint256 })), operator_ca_file_sha256: opts.ca.sha256 } : { default_trust_plus_operator_ca: false },
    tls: hs,
    tls_unverified: rawHs,
    requests: ctx.log.filter(e => e.kind === 'http'),
    notes,
    ...(ctx.extraHeader ? { extra_request_header: { name: ctx.extraHeader.name, value: REDACTED, value_source: `env:${LIVE_BYPASS_ENV}`, sent_to: `https://${ctx.siteHost}` } } : {}),
    verdicts: Object.fromEntries(Object.entries(controls).map(([id, c]) => [id, c.status]))
  };
  if (secret) observation = redactSecret(observation, secret);
  const canonical = canonicalize(observation);
  if (secret && canonical.includes(secret)) throw new Error('live probe: redaction of the extra request header failed');
  const sha256 = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  for (const c of Object.values(controls)) Object.assign(c, { observed_at: observedAt, observation_sha256: sha256, scope: SCOPE_STATEMENT });
  return {
    schema: LIVE_SCHEMA,
    observed_at: observedAt,
    site_host: ctx.siteHost,
    controls,
    observation,
    sha256,
    size_bytes: Buffer.byteLength(canonical, 'utf8'),
    plaintext_served: plaintextServed,
    findings: Object.entries(controls).filter(([, c]) => c.status === 'FAIL').flatMap(([id, c]) => (c.findings.length ? c.findings : [{ reason: c.details }]).map(f => ({
      rule_id: `live-${id}`, source_tool: TOOL_NAME, severity: id.startsWith('SEC') ? 'HIGH' : 'MEDIUM', cqs_control_id: id,
      file: f.url || ctx.site.href, line: 1, column: 1, message: f.reason || c.details, details: f
    })))
  };
}

// =============================================================================
// Merge into the scan evidence
// =============================================================================

/**
 * Merges a live result into the native scan evidence (mutates scanResult). Call BEFORE report
 * ingestion so its "no report supplied" placeholders cannot mask live verdicts.
 *  - FAIL > UNEXECUTED > PASS > N/A: a live FAIL beats a config PASS; a live PASS never clears a
 *    native FAIL or UNEXECUTED (the live site may not be this commit). At equal rank the live
 *    observation replaces the config one (direct observation), keeping the other as context.
 *  - A network failure (UNEXECUTED) is merged like any verdict; an inconclusive observation
 *    (nothing to judge, e.g. no fingerprinted asset) only fills a control nobody evaluated.
 */
function applyLiveEvidence(scanResult, live) {
  if (!scanResult.raw_evidence || typeof scanResult.raw_evidence !== 'object') scanResult.raw_evidence = {};
  if (!scanResult.gate_evidence || typeof scanResult.gate_evidence !== 'object') scanResult.gate_evidence = {};
  if (!scanResult.detailed_findings || typeof scanResult.detailed_findings !== 'object') scanResult.detailed_findings = {};
  const raw = scanResult.raw_evidence;
  const ge = scanResult.gate_evidence;
  for (const [id, c] of Object.entries(live.controls)) {
    const tagged = { ...c, ingested_from: '--live' };
    const existing = raw[id];
    if (!existing) { raw[id] = tagged; continue; }
    if (c.live_inconclusive) { raw[id] = { ...existing, live_observation: { status: c.status, details: c.details } }; continue; }
    if (rankOf(tagged) >= rankOf(existing)) {
      raw[id] = { ...tagged, superseded_evidence: { status: existing.status, evidence_kind: existing.evidence_kind || null, details: existing.details || null } };
    } else {
      raw[id] = { ...existing, live_observation: { status: c.status, details: c.details } };
    }
  }
  if (live.plaintext_served) {
    const msg = `Gate Breaker Triggered: ${live.site_host} serves content over plaintext HTTP (live observation ${live.observed_at}).`;
    if (ge['GB-01'] === true && typeof ge['GB-01_details'] === 'string' && !ge['GB-01_details'].includes(msg)) ge['GB-01_details'] = `${ge['GB-01_details']} | ${msg}`;
    else if (ge['GB-01'] !== true) { ge['GB-01'] = true; ge['GB-01_details'] = msg; }
  }
  ge.live_site = {
    schema: LIVE_SCHEMA,
    site_host: live.site_host,
    observed_at: live.observed_at,
    sha256: live.sha256,
    canonicalization: 'RFC 8785 (JCS) of observation',
    scope: SCOPE_STATEMENT,
    observation: live.observation
  };
  if (live.findings.length) scanResult.detailed_findings.LiveSiteProbe = (scanResult.detailed_findings.LiveSiteProbe || []).concat(live.findings);
  return ge.live_site;
}

/** The ingested_reports entry that binds the live observation (append after report ingestion). */
function liveBinding(live) {
  return {
    flag: '--live',
    kind: 'live-site-observation',
    path: null,
    sha256: live.sha256,
    size_bytes: live.size_bytes,
    inside_scanned_target: false,
    tool: TOOL_NAME,
    tool_version: live.observation.tool_version,
    site_host: live.site_host,
    observed_at: live.observed_at,
    scope: SCOPE_STATEMENT
  };
}

module.exports = {
  LIVE_SCHEMA,
  LIVE_BYPASS_ENV,
  redactSecret,
  LIVE_CONTROLS,
  SCOPE_STATEMENT,
  REQUEST_TIMEOUT_MS,
  TOTAL_TIMEOUT_MS,
  MAX_REQUESTS,
  CERT_MIN_DAYS_LEFT,
  LiveConfigError,
  prepareLiveOptions,
  runLiveSiteProbe,
  applyLiveEvidence,
  liveBinding,
  // exported for unit tests
  scanStack,
  normalizeLivePath,
  // Budgeted primitives & validators reused by the continuous monitor (castle-gate/monitor).
  internals: Object.freeze({
    makeContext, reserve, tlsHandshake, fetchOnce, fetchPage, inspectLocation, headerValues, metaCsp,
    discoverSitemapPaths, sameOriginPath, evaluateTls, evaluatePlainHttp, evaluatePageCsp, evaluatePageFrame,
    headerCheck, aggregatePages, evaluateVersionDisclosure, errorRecord, chainFacts, signatureAlgorithmOf, revocationFacts,
    readLiveCa, toolVersion, MAX_EXTRA_PATHS, MAX_REDIRECT_HOPS, MAX_BODY_BYTES
  })
};
