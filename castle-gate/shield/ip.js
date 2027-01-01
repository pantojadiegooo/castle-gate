/**
 * Castle Shield — IP address helpers (dependency-free, deterministic).
 *
 * parseIp       canonical form for IPv4 / IPv6 (IPv4-mapped IPv6 is folded to IPv4)
 * parseCidr     "203.0.113.0/24" | "2001:db8::/32" | bare address (=> /32 or /128)
 * inCidr        membership test
 * subnetKey     aggregation key (/24 for IPv4, /64 for IPv6) — used for ALERTS only, never for blocks
 * classify      public | loopback | private | link-local | unspecified | multicast | cgnat | reserved
 */

'use strict';

const net = require('net');

function v6Bytes(addr) {
  let s = addr.toLowerCase();
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  let tail4 = null;
  const lastColon = s.lastIndexOf(':');
  if (s.slice(lastColon + 1).includes('.')) {
    tail4 = s.slice(lastColon + 1);
    s = s.slice(0, lastColon + 1) + '0:0';
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const groups = head.concat(new Array(fill).fill('0'), tail);
  if (groups.length !== 8) return null;
  const buf = Buffer.alloc(16);
  groups.forEach((g, i) => { const n = parseInt(g || '0', 16); if (!Number.isFinite(n) || n > 0xffff) throw new Error('bad'); buf.writeUInt16BE(n, i * 2); });
  if (tail4) {
    const p = tail4.split('.').map(Number);
    buf[12] = p[0]; buf[13] = p[1]; buf[14] = p[2]; buf[15] = p[3];
  }
  return buf;
}

/** @returns {{v:4|6, bytes:Buffer, canonical:string}|null} */
function parseIp(input) {
  if (typeof input !== 'string') return null;
  const s = input.trim().replace(/^\[|\]$/g, '');
  if (!s || s.length > 64) return null;
  const kind = net.isIP(s);
  if (kind === 4) {
    const bytes = Buffer.from(s.split('.').map(Number));
    return { v: 4, bytes, canonical: Array.from(bytes).join('.') };
  }
  if (kind === 6) {
    let bytes;
    try { bytes = v6Bytes(s); } catch (e) { return null; }
    if (!bytes) return null;
    // IPv4-mapped (::ffff:a.b.c.d) => treat as the IPv4 address so one client has one key.
    if (bytes.subarray(0, 10).every(b => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
      const b4 = Buffer.from(bytes.subarray(12));
      return { v: 4, bytes: b4, canonical: Array.from(b4).join('.') };
    }
    const groups = [];
    for (let i = 0; i < 16; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
    // RFC 5952: compress the longest run (>=2) of zero groups.
    let best = -1; let bestLen = 0;
    for (let i = 0; i < 8;) {
      if (groups[i] !== '0') { i++; continue; }
      let j = i; while (j < 8 && groups[j] === '0') j++;
      if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; }
      i = j;
    }
    let canonical;
    if (best >= 0) canonical = `${groups.slice(0, best).join(':')}::${groups.slice(best + bestLen).join(':')}`;
    else canonical = groups.join(':');
    return { v: 6, bytes, canonical };
  }
  return null;
}

/** @returns {{v:4|6, bytes:Buffer, prefix:number, canonical:string}|null} */
function parseCidr(input) {
  if (typeof input !== 'string') return null;
  const [addr, pfx, extra] = input.trim().split('/');
  if (extra !== undefined) return null;
  const ip = parseIp(addr);
  if (!ip) return null;
  const max = ip.v === 4 ? 32 : 128;
  let prefix = max;
  if (pfx !== undefined) {
    if (!/^\d{1,3}$/.test(pfx)) return null;
    prefix = Number(pfx);
    // An IPv4-mapped IPv6 CIDR was folded to IPv4 above: shift its prefix accordingly.
    if (ip.v === 4 && net.isIP(addr.replace(/^\[|\]$/g, '')) === 6) prefix -= 96;
    if (prefix < 0 || prefix > max) return null;
  }
  const bytes = Buffer.from(ip.bytes);
  for (let bit = prefix; bit < max; bit++) bytes[bit >> 3] &= ~(0x80 >> (bit & 7));
  const base = ip.v === 4 ? Array.from(bytes).join('.') : parseIp(bytesToV6(bytes)).canonical;
  return { v: ip.v, bytes, prefix, canonical: `${base}/${prefix}` };
}

function bytesToV6(bytes) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push(bytes.readUInt16BE(i).toString(16));
  return g.join(':');
}

function inCidr(ip, cidr) {
  const a = typeof ip === 'string' ? parseIp(ip) : ip;
  const c = typeof cidr === 'string' ? parseCidr(cidr) : cidr;
  if (!a || !c || a.v !== c.v) return false;
  const full = c.prefix >> 3; const rem = c.prefix & 7;
  for (let i = 0; i < full; i++) if (a.bytes[i] !== c.bytes[i]) return false;
  if (rem && ((a.bytes[full] ^ c.bytes[full]) & (0xff << (8 - rem)) & 0xff)) return false;
  return true;
}

function subnetKey(ip) {
  const a = typeof ip === 'string' ? parseIp(ip) : ip;
  if (!a) return null;
  return parseCidr(`${a.canonical}/${a.v === 4 ? 24 : 64}`).canonical;
}

const CLASSES = [
  ['0.0.0.0/8', 'unspecified'], ['127.0.0.0/8', 'loopback'], ['10.0.0.0/8', 'private'], ['172.16.0.0/12', 'private'],
  ['192.168.0.0/16', 'private'], ['169.254.0.0/16', 'link-local'], ['100.64.0.0/10', 'cgnat'], ['224.0.0.0/4', 'multicast'],
  ['240.0.0.0/4', 'reserved'], ['::/128', 'unspecified'], ['::1/128', 'loopback'], ['fc00::/7', 'private'],
  ['fe80::/10', 'link-local'], ['ff00::/8', 'multicast']
].map(([c, k]) => [parseCidr(c), k]);

/**
 * Network class. Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
 * are reported as "public": they never appear on the Internet and are what tests use.
 */
function classify(ip) {
  const a = typeof ip === 'string' ? parseIp(ip) : ip;
  if (!a) return 'invalid';
  for (const [c, k] of CLASSES) if (inCidr(a, c)) return k;
  return 'public';
}

/** Compiled allowlist: [{cidr, label}] -> matcher(ip) => label|null */
function compileAllowlist(entries) {
  const list = [];
  for (const e of entries || []) {
    const raw = typeof e === 'string' ? e : e && e.cidr;
    const c = parseCidr(raw);
    if (!c) throw new Error(`allowlist entry "${raw}" is not an IP address or CIDR`);
    if (c.prefix < (c.v === 4 ? 8 : 16)) throw new Error(`allowlist entry "${raw}" is too broad (minimum /8 IPv4, /16 IPv6)`);
    list.push({ cidr: c, label: (e && e.label) || c.canonical });
  }
  return (ip) => { const a = parseIp(ip); if (!a) return null; const hit = list.find(x => inCidr(a, x.cidr)); return hit ? hit.label : null; };
}

module.exports = { parseIp, parseCidr, inCidr, subnetKey, classify, compileAllowlist };
