/**
 * Castle Gate Monitor — certificate watch beyond the main hostname (opt-in, see docs/MONITOR.md).
 *
 *   tls_all_hosts: one handshake per watched hostname (the site host's www./bare counterpart and
 *                  every config.subdomains entry) -> expiry tiers, chain validity and SAN coverage
 *                  per host.
 *   tls_each_ip:   one handshake per resolved A/AAAA address of the site host (SNI = site host),
 *                  so a CDN/load-balancer edge still serving an old, expired or foreign certificate
 *                  is seen even when the edge this run happened to reach is healthy.
 *
 * Every handshake goes through the live probe's tlsHandshake and SHARES the observation's request
 * budget, per-request timeout and total deadline. No application data is sent, nothing is
 * followed, and no OCSP/CRL request is made (revocation pointers are recorded as evidence only).
 * A handshake that could not run is recorded as UNEXECUTED and never counts as a pass.
 */

'use strict';

const net = require('net');
const live = require('../evidence/live/live-site-probe');

const I = live.internals;
const MAX_TLS_HOSTS = 12;
const MAX_TLS_EDGES = 6;
const ALTNAME_ERR = /ALTNAME|HOSTNAME/i;

const daysLeft = (validTo, nowMs) => { const t = Date.parse(validTo); return Number.isFinite(t) ? Math.floor(((t - nowMs) / 86400000) * 10) / 10 : null; };

/** Context for one TLS endpoint that shares the parent's budget, deadline and request log. */
function endpointContext(parent, opts, host, address) {
  const c = I.makeContext({ siteUrl: `https://${net.isIPv6(host) ? `[${host}]` : host}:${parent.port}/`, ca: opts.ca, now: parent.now, maxRequests: parent.maxRequests, version: opts.version, timeoutMs: parent.timeoutMs });
  Object.defineProperty(c, 'used', { get: () => parent.used, set: (v) => { parent.used = v; } });
  c.deadline = parent.deadline;
  c.log = parent.log;
  c.maxRequests = parent.maxRequests;
  c.detailedChain = true;
  if (address) c.hostname = address; // connect to this address, SNI and identity check stay on `host`
  c.servername = net.isIP(host) ? undefined : host;
  return c;
}

/** Registrable domain of a host, or the host itself when it is not a public DNS name (localhost, tests). */
function apexOf(host) {
  const h = String(host || '').toLowerCase().replace(/^www\./, '');
  try { return require('./domain-watch').registrableDomain(h); } catch (e) { return h; }
}

/** Hostnames watched besides the site host itself: the apex and its www. variant, then config.subdomains. */
function watchedHosts(siteHostname, subdomains) {
  const h = String(siteHostname || '').toLowerCase();
  const out = [];
  if (h && !net.isIP(h)) {
    const apex = apexOf(h);
    for (const x of [apex, `www.${apex}`]) if (x !== h) out.push(x);
  }
  for (const s of subdomains || []) { const x = String(s).toLowerCase(); if (x !== h && !out.includes(x)) out.push(x); }
  return out.slice(0, MAX_TLS_HOSTS);
}

/** Reduces one handshake (verify:false, so the chain is always readable) to stored facts. */
function summarize(hs, host, address) {
  const rec = { host, address: address || null, ok: !!hs.ok };
  if (!hs.ok) { rec.error = hs.error || { code: 'UNKNOWN', class: 'network' }; return rec; }
  const authErr = hs.authorization_error || null;
  rec.chain_valid = hs.authorized === true || (!!authErr && ALTNAME_ERR.test(authErr));
  rec.chain_error = rec.chain_valid ? null : authErr || 'not authorized';
  rec.hostname_covered = !hs.identity_error && !(authErr && ALTNAME_ERR.test(authErr));
  rec.identity_error = hs.identity_error ? hs.identity_error.message : null;
  rec.protocol = hs.protocol || null;
  const chain = hs.peer_chain || [];
  const l = chain[0] || null;
  rec.leaf = l ? { fingerprint_sha256: l.fingerprint_sha256, subject: l.subject, issuer: l.issuer, valid_from: l.valid_from, valid_to: l.valid_to, subjectaltname: l.subjectaltname || null, spki_sha256: l.spki_sha256 || null, revocation: l.revocation || null } : null;
  rec.chain_fingerprints = chain.map(c => c.fingerprint_sha256);
  return rec;
}

/** Addresses of a host through the injected resolver; null when no resolver (connect by name). */
async function addressOf(resolver, host) {
  if (!resolver || net.isIP(host)) return { address: null };
  for (const fn of ['resolve4', 'resolve6']) {
    if (typeof resolver[fn] !== 'function') continue;
    try { const v = await resolver[fn](host); if (v && v.length) return { address: String(v[0]) }; } catch (e) {
      if (!e || !['ENODATA', 'ENOTFOUND', 'NODATA', 'NOTFOUND'].includes(e.code)) return { error: `${(e && e.code) || 'ERR'}: ${String((e && e.message) || e).slice(0, 120)}` };
    }
  }
  return { nx: true };
}

/** tls_all_hosts: one handshake per watched hostname. */
async function observeTlsHosts(ctx, opts, config) {
  const hosts = watchedHosts(ctx.hostname, config.subdomains);
  const out = [];
  for (const host of hosts) {
    const a = await addressOf(opts.resolver, host);
    if (a.nx) { out.push({ host, address: null, ok: false, not_resolving: true }); continue; }
    if (a.error) { out.push({ host, address: null, ok: false, error: { code: 'DNS', message: a.error, class: 'network' } }); continue; }
    const hs = await I.tlsHandshake(endpointContext(ctx, opts, host, a.address), { verify: false });
    out.push(summarize(hs, host, a.address));
  }
  const tried = out.filter(h => !h.not_resolving);
  const done = tried.filter(h => h.ok);
  let coverage;
  if (!hosts.length) coverage = 'N/A: no other hostname to watch';
  else if (!tried.length) coverage = `N/A: none of ${hosts.length} watched hostname(s) resolves`;
  else if (done.length === tried.length) coverage = `EXECUTED (${done.length} hostname(s))`;
  else if (done.length) coverage = `PARTIAL: ${done.length}/${tried.length} hostname(s) handshaken; ${tried.filter(h => !h.ok).map(h => `${h.host} UNEXECUTED (${h.error.code})`).join('; ')}`;
  else coverage = `UNEXECUTED: no handshake completed (${tried.map(h => `${h.host}: ${h.error.code}`).join('; ')})`;
  return { observation: { status: done.length ? 'OBSERVED' : 'UNEXECUTED', hosts: out }, coverage };
}

/** tls_each_ip: one handshake per resolved address of the site host (from the DNS snapshot). */
async function observeTlsEdges(ctx, opts, dnsSnap) {
  if (net.isIP(ctx.hostname)) return { observation: { status: 'N/A', edges: [] }, coverage: 'N/A: the site is addressed by IP' };
  if (!dnsSnap || dnsSnap.status !== 'OBSERVED') return { observation: { status: 'UNEXECUTED', edges: [] }, coverage: 'UNEXECUTED: no DNS snapshot of the site host (edges need its A/AAAA records)' };
  const all = [].concat(dnsSnap.records.A || [], dnsSnap.records.AAAA || []);
  const addrs = all.slice(0, MAX_TLS_EDGES);
  if (!addrs.length) return { observation: { status: 'UNEXECUTED', edges: [] }, coverage: 'UNEXECUTED: the site host has no A/AAAA record in the DNS snapshot' };
  const edges = [];
  for (const address of addrs) edges.push(summarize(await I.tlsHandshake(endpointContext(ctx, opts, ctx.hostname, address), { verify: false }), ctx.hostname, address));
  const done = edges.filter(e => e.ok);
  const capped = all.length > addrs.length ? `; ${all.length - addrs.length} address(es) beyond the cap of ${MAX_TLS_EDGES} not checked` : '';
  let coverage;
  if (done.length === edges.length) coverage = `EXECUTED (${done.length} edge(s)${capped})`;
  else if (done.length) coverage = `PARTIAL: ${done.length}/${edges.length} edge(s); ${edges.filter(e => !e.ok).map(e => `${e.address} UNEXECUTED (${e.error.code})`).join('; ')}${capped}`;
  else coverage = `UNEXECUTED: no edge handshake completed (${edges.map(e => `${e.address}: ${e.error.code}`).join('; ')})`;
  return { observation: { status: done.length ? 'OBSERVED' : 'UNEXECUTED', edges, addresses_total: all.length }, coverage };
}

/**
 * Alerts for tls_hosts / tls_edges. `tiers` is the evaluator's EXPIRY_TIERS; `mainLeaf` is the leaf
 * the main handshake saw (its expiry is already alerted once, so a host or edge serving that same
 * certificate is not alerted again for expiry).
 */
function evaluateTlsWatch(base, cur, add, { tiers, mainLeaf, nowMs }) {
  const site = cur.site_host;
  const mainFp = mainLeaf ? mainLeaf.fingerprint_sha256 : null;
  const expiry = (rec, subject, where) => {
    const l = rec.leaf;
    if (!l || l.fingerprint_sha256 === mainFp) return;
    const d = daysLeft(l.valid_to, nowMs);
    if (d === null) return;
    const tier = tiers.find(([lim]) => d <= lim);
    if (tier) add({ type: 'tls-expiry', severity: tier[1], subject, title: `Certificate served ${where} ${tier[2] === 'expired' ? 'has EXPIRED' : `expires in ${d} days`} (${tier[2]} tier)`, evidence: { host: rec.host, address: rec.address, days_left: d, tier: tier[2], valid_to: l.valid_to, subject: l.subject, issuer: l.issuer, fingerprint_sha256: l.fingerprint_sha256, revocation: l.revocation }, standards: ['CQS SEC-01.1'], action: 'Renew the certificate on that host/edge (check ACME/auto-renewal and every CDN or load-balancer node).' });
  };

  const th = cur.tls_hosts;
  if (th && th.status === 'OBSERVED') {
    const bHosts = new Map(((base.tls_hosts && base.tls_hosts.hosts) || []).map(h => [h.host, h]));
    for (const h of th.hosts) {
      const subject = `host:${h.host}`;
      if (!h.ok) {
        if (h.error && h.error.class === 'tls') add({ type: 'tls-invalid', severity: 'HIGH', subject, title: `TLS handshake with ${h.host} fails (${h.error.code})`, evidence: { host: h.host, address: h.address, error: h.error }, standards: ['CQS SEC-01.1'], action: `Repair TLS on ${h.host} or remove the hostname from DNS.` });
        else if (!h.not_resolving && bHosts.get(h.host) && bHosts.get(h.host).ok) add({ type: 'monitoring-gap', severity: 'LOW', subject: `tls-host:${h.host}`, title: `Certificate of ${h.host} could not be checked this run (it was at baseline)`, evidence: { host: h.host, error: h.error || null } });
        continue;
      }
      if (!h.chain_valid) add({ type: 'tls-invalid', severity: 'HIGH', subject, title: `TLS certificate of ${h.host} does not validate (${h.chain_error})`, evidence: { host: h.host, address: h.address, chain_error: h.chain_error, leaf: h.leaf }, standards: ['CQS SEC-01.1'], action: `Install a publicly trusted, complete chain on ${h.host}.` });
      if (!h.hostname_covered) add({ type: 'tls-hostname-mismatch', severity: 'HIGH', subject, title: `Certificate served for ${h.host} does not cover that name (SAN: ${(h.leaf && h.leaf.subjectaltname) || 'none'})`, evidence: { host: h.host, address: h.address, identity_error: h.identity_error, subjectaltname: h.leaf && h.leaf.subjectaltname, leaf_fingerprint_sha256: h.leaf && h.leaf.fingerprint_sha256 }, standards: ['CQS SEC-01.1', 'RFC 6125'], action: `Add ${h.host} to the certificate's subjectAltName (or stop serving HTTPS on it).` });
      expiry(h, subject, `for ${h.host}`);
    }
  }

  const te = cur.tls_edges;
  if (te && te.status === 'OBSERVED') {
    const ok = te.edges.filter(e => e.ok && e.leaf);
    const ref = mainLeaf ? { fingerprint_sha256: mainLeaf.fingerprint_sha256, issuer: mainLeaf.issuer } : (ok[0] ? ok[0].leaf : null);
    const fps = new Set(ok.map(e => e.leaf.fingerprint_sha256));
    for (const e of ok) {
      const subject = `edge:${e.address}`;
      expiry(e, subject, `by edge ${e.address} of ${site}`);
      if (!ref || e.leaf.fingerprint_sha256 === ref.fingerprint_sha256) continue;
      const d = daysLeft(e.leaf.valid_to, nowMs);
      const why = [];
      if (d !== null && d <= 0) why.push('expired');
      if (!e.chain_valid) why.push(`invalid chain (${e.chain_error})`);
      if (!e.hostname_covered) why.push('hostname not covered');
      if (e.leaf.issuer !== ref.issuer) why.push(`different issuer (${e.leaf.issuer})`);
      if (why.length) add({ type: 'tls-edge-mismatch', severity: 'HIGH', subject, title: `Edge ${e.address} of ${site} serves a different certificate than the other edges: ${why.join(', ')}`, evidence: { address: e.address, reasons: why, edge_leaf: e.leaf, reference_fingerprint_sha256: ref.fingerprint_sha256, reference_issuer: ref.issuer, distinct_leaves: fps.size, edges_checked: te.edges.length }, standards: ['CQS SEC-01.1'], action: 'Some visitors reach this edge: update the certificate on every CDN/load-balancer node, or remove the stale address from DNS.' });
    }
  }
}

module.exports = { observeTlsHosts, observeTlsEdges, evaluateTlsWatch, watchedHosts, apexOf, summarize, MAX_TLS_HOSTS, MAX_TLS_EDGES };
