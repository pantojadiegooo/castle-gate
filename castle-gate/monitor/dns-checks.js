/**
 * Castle Gate Monitor — DNS posture & drift (node:dns, or an injected resolver).
 *
 * Snapshot of the site host (A, AAAA, CNAME chain), the zone apex found by walking up to the first
 * name with NS records (NS, MX, SPF TXT, DMARC at _dmarc.<apex>), the effective CAA set (RFC 8659
 * tree climbing), and every operator-listed subdomain (CNAME chain + target resolution) for
 * dangling-CNAME takeover leads. DNSSEC validation needs a validating resolver (node:dns cannot ask
 * for DS/DNSKEY or read the AD bit): without an injected dnssec probe it is UNEXECUTED, never PASS.
 */

'use strict';

const dns = require('dns');
const net = require('net');
const { providerFor } = require('./takeover-fingerprints');

const MAX_CNAME_HOPS = 6;
const MAX_CLIMB = 6;
const DNS_TIMEOUT_MS = 5000;
const MAX_SUBDOMAINS = 50;

function makeResolver(servers) {
  const r = new dns.promises.Resolver({ timeout: DNS_TIMEOUT_MS, tries: 2 });
  if (servers && servers.length) r.setServers(servers);
  return r;
}

async function q(resolver, fn, name) {
  if (typeof resolver[fn] !== 'function') return { error: `resolver has no ${fn}` };
  try {
    const v = await resolver[fn](name);
    return { value: v };
  } catch (e) {
    if (e && (e.code === 'ENODATA' || e.code === 'ENOTFOUND' || e.code === dns.NODATA || e.code === dns.NOTFOUND)) return { value: [], nx: e.code === 'ENOTFOUND' || e.code === dns.NOTFOUND };
    return { error: `${e.code || 'ERR'}: ${String(e.message || e).slice(0, 120)}` };
  }
}

const sortU = (a) => Array.from(new Set(a)).sort();

async function cnameChain(resolver, name) {
  const chain = [];
  let cur = name;
  for (let i = 0; i < MAX_CNAME_HOPS; i++) {
    const r = await q(resolver, 'resolveCname', cur);
    if (r.error || !r.value || !r.value.length) break;
    cur = String(r.value[0]).replace(/\.$/, '').toLowerCase();
    if (chain.includes(cur)) break;
    chain.push(cur);
  }
  return chain;
}

async function climb(resolver, host, fn, accept) {
  const labels = host.split('.');
  for (let i = 0; i < Math.min(Math.max(1, labels.length - 1), MAX_CLIMB); i++) {
    const name = labels.slice(i).join('.');
    const r = await q(resolver, fn, name);
    if (r.error) return { name, error: r.error };
    if (r.value && r.value.length && (!accept || accept(r.value))) return { name, value: r.value };
  }
  return { name: null, value: [] };
}

/**
 * @param {string} host
 * @param {{resolver?: Object, servers?: string[], subdomains?: string[], dnssecProbe?: Function}} opts
 */
async function snapshotDns(host, opts = {}) {
  if (net.isIP(host) || host === 'localhost' || !host.includes('.')) {
    if (!opts.resolver) return { status: 'UNEXECUTED', reason: `${host} is not a public DNS name` };
  }
  const resolver = opts.resolver || makeResolver(opts.servers);
  const errors = [];
  const rec = async (fn, name) => { const r = await q(resolver, fn, name); if (r.error) errors.push(`${fn} ${name}: ${r.error}`); return r; };

  const a = await rec('resolve4', host);
  const aaaa = await rec('resolve6', host);
  const chain = await cnameChain(resolver, host);
  const apex = await climb(resolver, host, 'resolveNs');
  if (apex.error) errors.push(`resolveNs climb: ${apex.error}`);
  const zone = apex.name;
  const ns = zone ? sortU(apex.value.map(x => String(x).toLowerCase().replace(/\.$/, ''))) : [];
  const mx = zone ? await rec('resolveMx', zone) : { value: [] };
  const txt = zone ? await rec('resolveTxt', zone) : { value: [] };
  const dmarc = zone ? await rec('resolveTxt', `_dmarc.${zone}`) : { value: [] };
  const caa = await climb(resolver, host, 'resolveCaa');
  if (caa.error) errors.push(`resolveCaa climb: ${caa.error}`);
  const join = (t) => (Array.isArray(t) ? t.join('') : String(t));
  const spf = sortU((txt.value || []).map(join).filter(t => /^v=spf1\b/i.test(t)));
  const dmarcRec = sortU((dmarc.value || []).map(join).filter(t => /^v=DMARC1\b/i.test(t)));

  const subdomains = [];
  for (const sub of (opts.subdomains || []).slice(0, MAX_SUBDOMAINS)) {
    const c = await cnameChain(resolver, sub);
    const target = c[c.length - 1] || null;
    let targetNx = null;
    if (target) {
      const t4 = await q(resolver, 'resolve4', target);
      const t6 = await q(resolver, 'resolve6', target);
      targetNx = !t4.error && !t6.error && (t4.nx || t6.nx) && !(t4.value || []).length && !(t6.value || []).length;
    }
    const p = target ? providerFor(target) : null;
    subdomains.push({ name: sub, cname_chain: c, target, target_nxdomain: targetNx, provider: p ? p.provider : null, provider_nxdomain_signal: p ? p.nxdomain : null });
  }
  const siteTarget = chain[chain.length - 1] || null;
  const siteProvider = siteTarget ? providerFor(siteTarget) : null;
  let siteTargetNx = null;
  if (siteTarget) {
    const t4 = await q(resolver, 'resolve4', siteTarget);
    const t6 = await q(resolver, 'resolve6', siteTarget);
    siteTargetNx = !t4.error && !t6.error && (t4.nx || t6.nx) && !(t4.value || []).length && !(t6.value || []).length;
  }

  let dnssec = { status: 'UNEXECUTED', reason: 'node:dns cannot request DS/DNSKEY or observe the AD bit; supply a validating-resolver probe to check DNSSEC' };
  if (typeof opts.dnssecProbe === 'function') {
    try { dnssec = await opts.dnssecProbe(zone || host); } catch (e) { dnssec = { status: 'UNEXECUTED', reason: `dnssec probe failed: ${e.message}` }; }
  }

  return {
    status: errors.length && !(a.value || []).length && !(aaaa.value || []).length && !chain.length ? 'UNEXECUTED' : 'OBSERVED',
    host,
    zone,
    records: {
      A: sortU((a.value || []).map(String)),
      AAAA: sortU((aaaa.value || []).map(String)),
      CNAME: chain,
      NS: ns,
      MX: sortU((mx.value || []).map(m => `${m.priority} ${String(m.exchange).toLowerCase().replace(/\.$/, '')}`)),
      SPF: spf,
      DMARC: dmarcRec,
      CAA: sortU((caa.value || []).map(c => `${c.critical || 0} ${['issue', 'issuewild', 'iodef', 'contactemail', 'contactphone'].find(k => c[k] !== undefined) || 'unknown'} ${c.issue || c.issuewild || c.iodef || c.contactemail || c.contactphone || ''}`.trim())),
      CAA_owner: caa.name || null
    },
    site_cname_target: siteTarget,
    site_cname_provider: siteProvider ? siteProvider.provider : null,
    site_cname_target_nxdomain: siteTargetNx,
    subdomains,
    dnssec,
    errors: errors.slice(0, 20)
  };
}

const DNS_SEVERITY = { NS: 'HIGH', CNAME: 'MEDIUM', MX: 'MEDIUM', CAA: 'MEDIUM', A: 'LOW', AAAA: 'LOW', SPF: 'MEDIUM', DMARC: 'MEDIUM' };

/** Drift between baseline and current snapshot => [{record, severity, added, removed, detail}] */
function compareDns(base, cur) {
  const out = [];
  if (!base || base.status !== 'OBSERVED' || !cur || cur.status !== 'OBSERVED') return out;
  for (const k of Object.keys(DNS_SEVERITY)) {
    const b = base.records[k] || []; const c = cur.records[k] || [];
    const added = c.filter(x => !b.includes(x)); const removed = b.filter(x => !c.includes(x));
    if (!added.length && !removed.length) continue;
    let severity = DNS_SEVERITY[k];
    let detail = `${k} changed`;
    if (k === 'CAA' && b.length && !c.length) { severity = 'HIGH'; detail = 'CAA records removed: any CA may now issue certificates for the domain'; }
    if (k === 'DMARC' && b.length && !c.length) { severity = 'HIGH'; detail = 'DMARC record removed: the domain can be spoofed in e-mail'; }
    if (k === 'SPF' && c.some(x => /[+?]all\b/i.test(x)) && !b.some(x => /[+?]all\b/i.test(x))) { severity = 'HIGH'; detail = 'SPF now ends in +all/?all (anyone may send as the domain)'; }
    if (k === 'DMARC' && c.length && b.some(x => /p=(reject|quarantine)/i.test(x)) && c.every(x => /p=none/i.test(x))) { severity = 'HIGH'; detail = 'DMARC policy downgraded to p=none'; }
    if (k === 'NS') detail = 'authoritative name servers changed (registrar/DNS hijack indicator unless you migrated DNS)';
    out.push({ record: k, severity, added, removed, detail });
  }
  return out;
}

module.exports = { snapshotDns, compareDns, makeResolver, cnameChain };
