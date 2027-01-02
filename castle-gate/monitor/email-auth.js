/**
 * Castle Gate Monitor — e-mail authentication grading (SPF, DMARC, DKIM, MTA-STS, TLS-RPT).
 *
 * Works on the e-mail snapshot that domain-watch.js already records (`observation.domain.email`);
 * it adds no record type of its own except the recursive SPF lookup count, which follows the
 * operator's resolver through `include:` / `redirect=` (RFC 7208 §4.6.4: at most 10 DNS-querying
 * terms), bounded by MAX_SPF_QUERIES.
 *
 * Output:
 *   - gradeEmail()      -> { score, grade, checks: {spf, dmarc, dkim, transport}, findings[] } stored
 *                          in the observation (posture, re-evaluated every run);
 *   - postureAlerts()   -> one alert per open posture finding (email-spf-weak, email-dmarc-weak,
 *                          email-dkim-missing, email-transport-posture, email-null-mail-recommended);
 *   - weakenedAlerts()  -> `email-auth-weakened` HIGH when SPF's all qualifier or DMARC's p / sp /
 *                          pct got weaker than the accepted reference (drift: keeps alerting until
 *                          the operator accepts it, like every other domain-watch drift).
 *
 * A check whose records could not be read (DNS error => null in the snapshot) is UNEXECUTED and
 * raises nothing: absence is only claimed when the resolver answered NXDOMAIN/NODATA. DKIM with no
 * operator-listed selector is UNEXECUTED (selectors cannot be enumerated from DNS).
 */

'use strict';

const MAX_SPF_QUERIES = 15;
const SPF_LOOKUP_LIMIT = 10;
const STD_SPF = ['RFC 7208 (SPF)'];
const STD_DMARC = ['RFC 7489 (DMARC)'];
const STD_DKIM = ['RFC 6376 (DKIM)'];
const STD_TRANSPORT = ['RFC 8461 (MTA-STS)', 'RFC 8460 (TLS-RPT)'];
const SEV_PENALTY = { CRITICAL: 40, HIGH: 30, MEDIUM: 15, LOW: 5, INFO: 0 };
const DMARC_RANK = { missing: 0, none: 1, quarantine: 2, reject: 3 };
const SPF_RANK = { '+': 0, '?': 1, missing: 1, '~': 2, '-': 3 };

const lc = (s) => String(s || '').trim().toLowerCase();

/** SPF record -> { all, terms, includes, redirect, lookup_terms, mechanisms_other_than_all } */
function parseSpf(record) {
  const out = { all: null, includes: [], redirect: null, lookup_terms: 0, senders: 0 };
  const terms = String(record || '').trim().split(/\s+/).slice(1);
  for (const raw of terms) {
    const t = lc(raw);
    if (!t) continue;
    const m = /^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?:[:/](.*))?$/.exec(t);
    if (m) {
      const q = m[1] || '+';
      if (m[2] === 'all') { out.all = q; continue; }
      if (q === '+' || q === '?') out.senders++;
      if (['include', 'a', 'mx', 'ptr', 'exists'].includes(m[2])) out.lookup_terms++;
      if (m[2] === 'include' && m[3]) out.includes.push(m[3].replace(/\.$/, ''));
      continue;
    }
    const r = /^redirect=(.+)$/.exec(t);
    if (r) { out.redirect = r[1].replace(/\.$/, ''); out.lookup_terms++; out.senders++; }
  }
  return out;
}

/**
 * Recursive count of DNS-querying SPF terms (include, a, mx, ptr, exists, redirect), RFC 7208
 * §4.6.4. Bounded: at most MAX_SPF_QUERIES TXT lookups; stops once the limit is exceeded.
 * Returns { count, complete, exceeded, unresolved[], queries }.
 */
async function countSpfLookups(record, resolver, { maxQueries = MAX_SPF_QUERIES } = {}) {
  const state = { count: 0, queries: 0, unresolved: [], complete: true, seen: new Set() };
  async function walk(rec, depth) {
    const p = parseSpf(rec);
    state.count += p.lookup_terms;
    if (state.count > SPF_LOOKUP_LIMIT) return;
    for (const target of p.includes.concat(p.redirect ? [p.redirect] : [])) {
      if (state.count > SPF_LOOKUP_LIMIT) return;
      if (state.seen.has(target) || depth >= 10) continue;
      state.seen.add(target);
      if (state.queries >= maxQueries || !resolver || typeof resolver.resolveTxt !== 'function') { state.complete = false; state.unresolved.push(target); continue; }
      state.queries++;
      let txts;
      try { txts = (await resolver.resolveTxt(target)).map(r => (Array.isArray(r) ? r.join('') : String(r))); } catch (e) {
        if (e && ['ENODATA', 'ENOTFOUND', 'NODATA', 'NOTFOUND'].includes(e.code)) { state.unresolved.push(target); continue; }
        state.complete = false; state.unresolved.push(target); continue;
      }
      const spf = txts.filter(t => /^v=spf1\b/i.test(t));
      if (spf.length !== 1) { state.unresolved.push(target); continue; }
      await walk(spf[0], depth + 1);
    }
  }
  await walk(record, 0);
  return { count: state.count, exceeded: state.count > SPF_LOOKUP_LIMIT, complete: state.complete || state.count > SPF_LOOKUP_LIMIT, unresolved: state.unresolved.slice(0, 20), queries: state.queries };
}

/** DMARC record -> { p, sp, pct, rua, ruf } (RFC 7489 §6.3; unknown p => null). */
function parseDmarc(record) {
  const tags = {};
  for (const part of String(record || '').split(';')) {
    const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part);
    if (m) tags[m[1].toLowerCase()] = m[2];
  }
  const pol = (v) => (['none', 'quarantine', 'reject'].includes(lc(v)) ? lc(v) : null);
  const p = pol(tags.p);
  const pct = tags.pct !== undefined && /^\d{1,3}$/.test(tags.pct) ? Math.min(100, Number(tags.pct)) : 100;
  return { p, sp: tags.sp !== undefined ? pol(tags.sp) : null, pct, rua: !!(tags.rua && /mailto:/i.test(tags.rua)), ruf: !!(tags.ruf && /mailto:/i.test(tags.ruf)) };
}

const effectiveSp = (d) => (d.sp || d.p);

/** Strength summary used both for grading and for weakening detection against the reference. */
function strength(records) {
  if (!records) return null;
  const s = { spf: null, dmarc: null };
  if (Array.isArray(records.SPF)) {
    if (!records.SPF.length) s.spf = { rank: SPF_RANK.missing, all: 'missing' };
    else if (records.SPF.length === 1) { const p = parseSpf(records.SPF[0]); const q = p.all || (p.redirect ? null : '?'); s.spf = q === null ? null : { rank: SPF_RANK[q], all: `${q}all` }; }
  }
  if (Array.isArray(records.DMARC)) {
    if (!records.DMARC.length) s.dmarc = { p: 'missing', sp: 'missing', pct: 0, rank: 0, sp_rank: 0 };
    else if (records.DMARC.length === 1) {
      const d = parseDmarc(records.DMARC[0]);
      if (d.p) s.dmarc = { p: d.p, sp: effectiveSp(d), pct: d.pct, rank: DMARC_RANK[d.p], sp_rank: DMARC_RANK[effectiveSp(d)] };
    }
  }
  return s;
}

/**
 * Grade the e-mail snapshot of a domain observation.
 * @param {{status, records, spf_analysis?}} email
 * @param {string[]} selectors operator DKIM selectors
 */
function gradeEmail(email, selectors = []) {
  if (!email || !email.records || email.status === 'UNEXECUTED') return { status: 'UNEXECUTED', reason: (email && email.reason) || 'e-mail records were not observed', findings: [], checks: {} };
  const r = email.records;
  const findings = [];
  const checks = {};
  const f = (check, type, severity, title, action, standards, detail = {}) => findings.push({ check, type, severity, title, action, standards, detail });
  const mx = Array.isArray(r.MX) ? r.MX : null;
  const spf = Array.isArray(r.SPF) ? r.SPF : null;
  const dmarc = Array.isArray(r.DMARC) ? r.DMARC : null;
  const spfP = spf && spf.length === 1 ? parseSpf(spf[0]) : null;
  // Null-mail domain: answered "no MX" and SPF authorizes nobody (absent or only "-all").
  const sendsMail = spf === null ? null : (!spf.length ? false : (spf.length > 1 || spfP.senders > 0 || spfP.all === '+' || spfP.all === '?' || spfP.all === null));
  const nullMail = mx !== null && mx.length === 0 && sendsMail === false;

  if (nullMail) {
    const spfNull = spfP && spfP.all === '-' && spfP.senders === 0;
    const d = dmarc && dmarc.length === 1 ? parseDmarc(dmarc[0]) : null;
    const dmarcReject = d && d.p === 'reject' && effectiveSp(d) === 'reject';
    checks.spf = spfNull ? 'PASS' : 'FAIL';
    checks.dmarc = dmarc === null ? 'UNEXECUTED' : (dmarcReject ? 'PASS' : 'FAIL');
    checks.dkim = 'N/A (no mail)';
    checks.transport = 'N/A (no MX)';
    if (!spfNull || (dmarc !== null && !dmarcReject)) {
      const missing = [].concat(spfNull ? [] : ['SPF "v=spf1 -all"'], dmarc === null || dmarcReject ? [] : ['DMARC "v=DMARC1; p=reject"']);
      f('null-mail', 'email-null-mail-recommended', 'LOW', `Domain receives no mail (no MX) and sends none: publish ${missing.join(' and ')} so nobody can send as it`, 'Publish the null SPF record "v=spf1 -all" at the apex and "v=DMARC1; p=reject;" at _dmarc; optionally a null MX "0 ." (RFC 7505).', STD_SPF.concat(STD_DMARC, ['RFC 7505 (null MX)']), { missing });
    }
  } else {
    // SPF
    if (spf === null) checks.spf = 'UNEXECUTED';
    else if (!spf.length) { checks.spf = 'FAIL'; f('spf-missing', 'email-spf-weak', 'MEDIUM', 'No SPF record: receivers cannot tell which servers may send for the domain', 'Publish one "v=spf1 ... -all" TXT record listing the services that send your mail.', STD_SPF); }
    else if (spf.length > 1) { checks.spf = 'FAIL'; f('spf-multiple', 'email-spf-weak', 'MEDIUM', `${spf.length} SPF records: RFC 7208 §4.5 makes that a permanent error (SPF is ignored)`, 'Merge them into a single v=spf1 record.', STD_SPF, { count: spf.length }); }
    else {
      checks.spf = 'PASS';
      if (spfP.all === '+' || spfP.all === '?') { checks.spf = 'FAIL'; f('spf-all', 'email-spf-weak', 'HIGH', `SPF ends in ${spfP.all}all: ${spfP.all === '+' ? 'ANY server may send as the domain' : 'no protection (neutral)'}`, 'End the SPF record with -all (or ~all while testing).', STD_SPF, { all: `${spfP.all}all` }); }
      else if (spfP.all === null && !spfP.redirect) { checks.spf = 'FAIL'; f('spf-all', 'email-spf-weak', 'HIGH', 'SPF has no "all" mechanism: unlisted servers get a neutral result (same as ?all)', 'End the SPF record with -all (or ~all while testing).', STD_SPF, { all: 'none' }); }
      else if (spfP.all === '~') f('spf-softfail', 'email-spf-weak', 'INFO', 'SPF ends in ~all (soft fail); -all is stricter once every sender is listed', 'When DMARC reports show every legitimate sender passes, change ~all to -all.', STD_SPF, { all: '~all' });
      const la = email.spf_analysis;
      if (la && la.exceeded) { checks.spf = 'FAIL'; f('spf-lookups', 'email-spf-weak', 'MEDIUM', `SPF needs ${la.count} DNS lookups (limit 10, RFC 7208 §4.6.4): receivers return permerror and SPF fails`, 'Flatten or trim include: chains so the total stays at 10 or less.', STD_SPF, { lookups: la.count }); }
      else if (la && !la.complete && checks.spf === 'PASS') checks.spf = 'PARTIAL (lookup count incomplete)';
    }
    // DMARC
    if (dmarc === null) checks.dmarc = 'UNEXECUTED';
    else if (!dmarc.length) { checks.dmarc = 'FAIL'; f('dmarc-missing', 'email-dmarc-weak', 'HIGH', 'No DMARC record: the domain can be spoofed in the From: line that people see', 'Publish "v=DMARC1; p=none; rua=mailto:..." at _dmarc, read the reports, then move to quarantine/reject.', STD_DMARC); }
    else if (dmarc.length > 1) { checks.dmarc = 'FAIL'; f('dmarc-multiple', 'email-dmarc-weak', 'MEDIUM', `${dmarc.length} DMARC records: receivers ignore DMARC (RFC 7489 §6.6.3)`, 'Keep exactly one v=DMARC1 record at _dmarc.', STD_DMARC, { count: dmarc.length }); }
    else {
      const d = parseDmarc(dmarc[0]);
      checks.dmarc = 'PASS';
      if (!d.p) { checks.dmarc = 'FAIL'; f('dmarc-invalid', 'email-dmarc-weak', 'MEDIUM', 'DMARC record has no valid p= policy (receivers ignore it)', 'Set p=none, quarantine or reject.', STD_DMARC); }
      else {
        if (d.p === 'none') { checks.dmarc = 'FAIL'; f('dmarc-p-none', 'email-dmarc-weak', 'MEDIUM', 'DMARC policy is p=none: spoofed mail is still delivered (monitoring only)', 'After checking the rua reports, move to p=quarantine and then p=reject.', STD_DMARC, { p: d.p }); }
        if (d.p !== 'none' && d.pct < 100) f('dmarc-pct', 'email-dmarc-weak', 'LOW', `DMARC applies to only pct=${d.pct}% of failing mail`, 'Raise pct to 100 (or remove the tag).', STD_DMARC, { pct: d.pct });
        if (!d.rua) f('dmarc-rua', 'email-dmarc-weak', 'LOW', 'DMARC has no rua= address: nobody receives the aggregate reports', 'Add rua=mailto:<reports address> to see who sends as the domain.', STD_DMARC);
        if (d.sp && DMARC_RANK[d.sp] < DMARC_RANK[d.p]) f('dmarc-sp', 'email-dmarc-weak', d.sp === 'none' ? 'MEDIUM' : 'LOW', `Subdomain policy sp=${d.sp} is weaker than p=${d.p}: subdomains can be spoofed more easily`, 'Set sp to the same policy as p (or remove sp).', STD_DMARC, { p: d.p, sp: d.sp });
      }
    }
    // DKIM
    const dk = r.DKIM || {};
    const sels = Object.keys(dk);
    if (!selectors.length || !sels.length) checks.dkim = 'UNEXECUTED (no DKIM selector configured: selectors cannot be listed from DNS)';
    else {
      const found = sels.filter(s => Array.isArray(dk[s]) && dk[s].some(k => !/revoked/.test(k)));
      const unread = sels.filter(s => dk[s] === null);
      if (found.length) checks.dkim = 'PASS';
      else if (unread.length) checks.dkim = `UNEXECUTED (selector(s) ${unread.join(', ')} could not be read)`;
      else { checks.dkim = 'FAIL'; f('dkim-missing', 'email-dkim-missing', 'MEDIUM', `No DKIM key found for the configured selector(s) ${sels.join(', ')}`, 'Publish the DKIM public key your mail provider gives you, or update the selector list in the monitor.', STD_DKIM, { selectors: sels }); }
    }
    // Transport (only meaningful when the domain receives mail)
    if (mx === null) checks.transport = 'UNEXECUTED';
    else if (!mx.length) checks.transport = 'N/A (no MX)';
    else {
      checks.transport = 'PASS';
      const sts = r.MTA_STS; const pol = r.MTA_STS_POLICY; const rpt = r.TLS_RPT;
      if (Array.isArray(sts) && !sts.length) { checks.transport = 'FAIL'; f('mta-sts-missing', 'email-transport-posture', 'LOW', 'No MTA-STS: mail sent to the domain can be downgraded to unencrypted SMTP', 'Publish _mta-sts TXT and https://mta-sts.<domain>/.well-known/mta-sts.txt in mode: enforce.', STD_TRANSPORT); }
      else if (pol && pol.mode && pol.mode !== 'enforce') { checks.transport = 'FAIL'; f('mta-sts-mode', 'email-transport-posture', 'LOW', `MTA-STS policy is in mode: ${pol.mode} (not enforced)`, 'Switch the policy to mode: enforce once TLS-RPT reports are clean.', STD_TRANSPORT, { mode: pol.mode }); }
      if (Array.isArray(rpt) && !rpt.length) { checks.transport = 'FAIL'; f('tls-rpt-missing', 'email-transport-posture', 'LOW', 'No TLS-RPT record: TLS delivery failures to the domain go unreported', 'Publish "v=TLSRPTv1; rua=mailto:..." at _smtp._tls.', STD_TRANSPORT); }
      if ([sts, rpt].some(x => x === null) && checks.transport === 'PASS') checks.transport = 'UNEXECUTED';
    }
  }
  const score = Math.max(0, 100 - findings.reduce((s, x) => s + SEV_PENALTY[x.severity], 0));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const unexecuted = Object.entries(checks).filter(([, v]) => /^UNEXECUTED|^PARTIAL/.test(v)).map(([k]) => k);
  return { status: unexecuted.length ? 'PARTIAL' : 'OBSERVED', score, grade, null_mail: nullMail, checks, unexecuted, findings, strength: strength(r) };
}

/** One alert per open posture finding (INFO findings are recorded in the grade, not alerted). */
function postureAlerts(domain, grade, add) {
  if (!grade || !grade.findings) return;
  for (const x of grade.findings) {
    if (x.severity === 'INFO') continue;
    add({ type: x.type, severity: x.severity, subject: `${domain}|${x.check}`, title: `${domain}: ${x.title}`, evidence: { check: x.check, grade: grade.grade, score: grade.score, ...x.detail }, standards: x.standards, action: x.action }, false);
  }
}

/** `email-auth-weakened` HIGH when the accepted reference was stronger (drift). */
function weakenedAlerts(domain, refRecords, curRecords, add) {
  const b = strength(refRecords); const c = strength(curRecords);
  if (!b || !c) return;
  const changes = [];
  if (b.spf && c.spf && c.spf.rank < b.spf.rank) changes.push({ record: 'SPF', before: b.spf.all, now: c.spf.all });
  if (b.dmarc && c.dmarc) {
    if (c.dmarc.rank < b.dmarc.rank) changes.push({ record: 'DMARC p', before: b.dmarc.p, now: c.dmarc.p });
    else if (c.dmarc.sp_rank < b.dmarc.sp_rank) changes.push({ record: 'DMARC sp', before: b.dmarc.sp, now: c.dmarc.sp });
    if (c.dmarc.rank > 1 && b.dmarc.rank === c.dmarc.rank && c.dmarc.pct < b.dmarc.pct) changes.push({ record: 'DMARC pct', before: String(b.dmarc.pct), now: String(c.dmarc.pct) });
  }
  for (const ch of changes) {
    add({ type: 'email-auth-weakened', severity: 'HIGH', subject: `${domain}|${ch.record}|${ch.now}`, title: `${ch.record} of ${domain} weakened since the accepted state: ${ch.before} -> ${ch.now}`, evidence: ch, standards: ch.record === 'SPF' ? STD_SPF : STD_DMARC, action: 'Confirm with whoever manages the e-mail; restore the stronger policy unless the change was deliberate (then accept it with --rdap-accept).' }, true);
  }
}

module.exports = { parseSpf, parseDmarc, countSpfLookups, gradeEmail, postureAlerts, weakenedAlerts, strength, SPF_LOOKUP_LIMIT, MAX_SPF_QUERIES };
