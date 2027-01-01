/**
 * Castle Hunter — fix PREPARATION (never pushed, never merged, never deployed).
 *
 * For findings that a configuration change fixes, Castle Hunter prepares a commit on a NEW LOCAL
 * branch of the site repository the operator named (--fix-repo host=/abs/path), through a temporary
 * `git worktree` so the owner's checkout, index and current branch are never touched:
 *
 *   castle-hunter/fix-http-headers   vercel.json only: HSTS, nosniff, Referrer-Policy,
 *                                    Permissions-Policy, X-Frame-Options, a non-breaking CSP baseline
 *                                    (+ strict Report-Only), upgrade-insecure-requests, and missing
 *                                    cookie flags when the cookie itself is set by a vercel.json rule
 *   castle-hunter/fix-security-txt   public/.well-known/security.txt (needs --security-contact)
 *   castle-hunter/fix-source-maps    one-token flip of an explicit `sourcemap: true` /
 *                                    `productionBrowserSourceMaps: true` in a single build config file
 *
 * Each branch: allowed-files check before commit, repository hooks disabled, unsigned commit with a
 * Castle Hunter identity, `branch.<name>.pushRemote = castle-hunter-no-push` guard, Castle Gate scan
 * of the prepared tree, PR-DESCRIPTION.md + fix-plan.json. An existing branch is never overwritten.
 * Everything else (code changes) gets a remediation plan only (REMEDIATION-PLAN.md).
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const lessons = require('./lessons');
const { parseCsp, isVercelCatchAll } = require('../analyzers/deploy-config-probe');

const BIN = path.join(__dirname, '..', '..', 'bin', 'castle-gate.js');
const PLAN_SCHEMA = 'castle-gate/hunter-fix/v1';
const BUILD_CONFIGS = ['vite.config.js', 'vite.config.ts', 'vite.config.mjs', 'vite.config.mts', 'astro.config.mjs', 'astro.config.js', 'astro.config.ts', 'next.config.js', 'next.config.mjs', 'next.config.ts'];

class FixError extends Error {}

function git(cwd, args, hooksDir) {
  const full = ['-c', `core.hooksPath=${hooksDir}`, '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', '-c', 'core.fsmonitor=false', ...args];
  return execFileSync('git', full, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '' }, timeout: 60000 }).trim();
}

function runGateScan(dir, level, outDir) {
  const scanOut = path.join(outDir, 'gate-scan');
  fs.mkdirSync(scanOut, { recursive: true });
  const r = spawnSync(process.execPath, [BIN, 'scan', '--dir', dir, '--level', level, '--offline', '--json', '--output-dir', scanOut], { encoding: 'utf8', timeout: 300000, maxBuffer: 64 * 1024 * 1024 });
  let state = null; let blockers = [];
  try { const j = JSON.parse(r.stdout); state = j.gate_decision ? j.gate_decision.gate_state : null; blockers = (j.gate_decision && j.gate_decision.blockers || []).slice(0, 15).map(b => `[${b.code || b.type}] ${String(b.message || b.details || '').slice(0, 200)}`); } catch (e) { /* not JSON */ }
  fs.writeFileSync(path.join(scanOut, 'scan-stdout.json'), r.stdout || '', 'utf8');
  return { command: `castle-gate scan --dir <prepared tree> --level ${level} --offline --json`, exit_code: r.status, gate_state: state, blockers };
}

// ------------------------------------------------------------------ change builders (pure)

/** Merges required headers into the vercel.json catch-all rule. Returns {text, changes} or {error}. */
function patchVercelJson(originalText, findings) {
  let j = {};
  if (originalText !== null) { try { j = JSON.parse(originalText); } catch (e) { return { error: `vercel.json is not valid JSON (${e.message})` }; } }
  if (!j || typeof j !== 'object' || Array.isArray(j)) return { error: 'vercel.json is not an object' };
  if (Array.isArray(j.routes)) return { error: 'vercel.json uses legacy "routes" (headers cannot be added next to routes); plan only' };
  const want = {}; const cspAdd = {}; let reportOnly = null; const cookieFixes = [];
  for (const f of findings) {
    if (!f.fix) continue;
    if (f.fix.kind === 'vercel-headers') {
      Object.assign(want, f.fix.headers || {});
      for (const [d, v] of Object.entries(f.fix.csp_directives || {})) cspAdd[d] = v;
      if (f.fix.csp_report_only) reportOnly = f.fix.csp_report_only;
    } else if (f.fix.kind === 'cookie-flags') cookieFixes.push(f.fix);
  }
  j.headers = Array.isArray(j.headers) ? j.headers : [];
  let rule = j.headers.find(r => r && isVercelCatchAll(r.source) && !r.has && !r.missing && Array.isArray(r.headers));
  if (!rule) { rule = { source: '/(.*)', headers: [] }; j.headers.push(rule); }
  const changes = [];
  const set = (key, value) => {
    const cur = rule.headers.find(h => h && typeof h.key === 'string' && h.key.toLowerCase() === key.toLowerCase());
    if (cur) { if (cur.value !== value) { changes.push(`${key}: "${cur.value}" -> "${value}"`); cur.value = value; } } else { rule.headers.push({ key, value }); changes.push(`${key}: added "${value}"`); }
  };
  for (const [k, v] of Object.entries(want)) set(k, v);
  if (Object.keys(cspAdd).length) {
    const cur = rule.headers.find(h => h && /^content-security-policy$/i.test(h.key));
    const d = cur ? parseCsp(cur.value) : {};
    for (const [name, val] of Object.entries(cspAdd)) if (d[name] === undefined) d[name] = val; // only ADD directives, never relax one
    set('Content-Security-Policy', Object.entries(d).map(([n, v]) => [n].concat(v).join(' ')).join('; '));
  }
  if (reportOnly && !rule.headers.some(h => h && /^content-security-policy-report-only$/i.test(h.key))) set('Content-Security-Policy-Report-Only', reportOnly);
  for (const c of cookieFixes) {
    for (const r of j.headers) for (const h of (r && r.headers) || []) {
      if (!h || !/^set-cookie$/i.test(h.key) || String(h.value).split('=')[0].trim() !== c.cookie) continue;
      let v = String(h.value);
      for (const flag of c.add) if (!new RegExp(`;\\s*${flag}\\b`, 'i').test(v)) v += flag === 'SameSite' ? '; SameSite=Lax' : `; ${flag}`;
      if (v !== h.value) { changes.push(`Set-Cookie ${c.cookie}: added ${c.add.join(', ')}`); h.value = v; }
    }
  }
  if (!changes.length) return { text: originalText, changes };
  const indent = originalText ? ((/\n([ \t]+)"/.exec(originalText) || [null, '  '])[1]) : '  ';
  return { text: JSON.stringify(j, null, indent.includes('\t') ? '\t' : indent.length) + '\n', changes };
}

function securityTxt(contact, now) {
  const expires = new Date(now + 180 * 24 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, '.000Z');
  return `# RFC 9116 security.txt — prepared by Castle Hunter for owner review\nContact: ${contact}\nExpires: ${expires}\nPreferred-Languages: es, en\n`;
}

function patchSourceMaps(dir) {
  const hits = [];
  for (const f of BUILD_CONFIGS) {
    const p = path.join(dir, f);
    if (!fs.existsSync(p)) continue;
    const t = fs.readFileSync(p, 'utf8');
    const m = t.match(/\b(sourcemap|productionBrowserSourceMaps)\s*:\s*true\b/g) || [];
    if (m.length) hits.push({ file: f, count: m.length, text: t });
  }
  if (hits.length !== 1 || hits[0].count !== 1) return { error: hits.length ? `ambiguous build config (${hits.map(h => `${h.file}×${h.count}`).join(', ')}); plan only` : 'no explicit `sourcemap: true` / `productionBrowserSourceMaps: true` found; plan only' };
  const h = hits[0];
  return { file: h.file, text: h.text.replace(/\b(sourcemap|productionBrowserSourceMaps)(\s*:\s*)true\b/, '$1$2false'), changes: [`${h.file}: source maps disabled for production builds`] };
}

// ------------------------------------------------------------------ branch preparation

function prDescription(p) {
  const L = [];
  L.push(`# ${p.title}`, '', '> Prepared by **Castle Hunter** (Castle Gate) for owner review. Nothing was pushed, merged or deployed.', '> Push, draft PR, merge and deploy are separate steps that only the owner approves.', '');
  L.push('## Findings fixed', '');
  for (const f of p.findings) L.push(`- **${f.severity}** \`${f.type}\` on \`${f.host}\` — ${f.title} (${(f.references || []).join(', ')})`);
  L.push('', '## Change', '', `Files: ${p.files_changed.map(f => `\`${f}\``).join(', ')}`, '');
  for (const c of p.changes) L.push(`- ${c}`);
  if (p.notes.length) { L.push('', '## Review notes'); for (const n of p.notes) L.push(`- ${n}`); }
  L.push('', '## Verification on the prepared branch', '');
  L.push(`- Castle Gate scan: state \`${p.gate_scan ? p.gate_scan.gate_state : 'not run'}\`${p.gate_scan ? `, exit ${p.gate_scan.exit_code}` : ''}`);
  if (p.gate_scan && p.gate_scan.blockers.length) for (const b of p.gate_scan.blockers) L.push(`  - ${b}`);
  if (p.expectations) for (const r of p.expectations.results) L.push(`- Lesson expectation \`${r.expectation.kind}${r.expectation.header ? ` ${r.expectation.header}` : ''}\`: ${r.ok === true ? 'met' : r.ok === false ? `**not met** (${r.reason})` : r.reason}`);
  L.push('', '## Reproduce the original findings', '', '```sh');
  for (const f of p.findings) for (const r of f.reproduction || []) L.push(r);
  L.push('```', '', '## Owner approval required', '', '- [ ] Review the diff.', `- [ ] Push and open a **draft** PR yourself: \`git push origin ${p.branch}\` (Castle Hunter set pushRemote=castle-hunter-no-push so a bare \`git push\` fails).`, '- [ ] Let CI Castle Gate pass, merge, deploy, then let the next nightly hunt confirm the fix.');
  return L.join('\n') + '\n';
}

function prepareBranch({ repo, branch, title, files, findings, notes, outDir, gateLevel, skipGateScan, hooksDir, expectations }) {
  let exists = true;
  try { git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`], hooksDir); } catch (e) { exists = false; }
  if (exists) return { status: 'skipped', branch, reason: `branch ${branch} already exists; Castle Hunter never overwrites a branch` };
  const wt = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-hunter-fix-'));
  fs.rmdirSync(wt);
  let commit = null; let filesChanged = []; let gate = null; let exp = null;
  git(repo, ['worktree', 'add', '--quiet', '-b', branch, wt, 'HEAD'], hooksDir);
  try {
    git(repo, ['config', `branch.${branch}.pushRemote`, 'castle-hunter-no-push'], hooksDir);
    for (const [rel, text] of Object.entries(files.contents)) { fs.mkdirSync(path.dirname(path.join(wt, rel)), { recursive: true }); fs.writeFileSync(path.join(wt, rel), text, 'utf8'); }
    git(wt, ['add', '--', ...Object.keys(files.contents)], hooksDir);
    filesChanged = git(wt, ['diff', '--cached', '--name-only'], hooksDir).split('\n').filter(Boolean);
    const extra = filesChanged.filter(f => !files.allowed.includes(f));
    if (extra.length) throw new FixError(`unexpected files changed (${extra.join(', ')}); aborting without committing`);
    if (!filesChanged.length) throw new FixError('no change produced');
    git(wt, ['-c', 'user.name=Castle Hunter', '-c', 'user.email=castle-hunter@localhost', 'commit', '--quiet', '--no-verify', '-m', `${title}\n\nPrepared by Castle Hunter for owner review. Not pushed, not merged, not deployed.`], hooksDir);
    commit = git(wt, ['rev-parse', 'HEAD'], hooksDir);
    if (expectations && expectations.length) exp = lessons.checkRepoAgainstExpectations(wt, expectations);
    if (!skipGateScan) gate = runGateScan(wt, gateLevel, outDir);
  } catch (e) {
    try { git(repo, ['worktree', 'remove', '--force', wt], hooksDir); } catch (e2) { fs.rmSync(wt, { recursive: true, force: true }); }
    try { git(repo, ['branch', '-D', branch], hooksDir); } catch (e3) { /* ignore */ }
    try { git(repo, ['config', '--unset', `branch.${branch}.pushRemote`], hooksDir); } catch (e4) { /* ignore */ }
    if (e instanceof FixError) return { status: 'failed', branch, reason: e.message };
    throw e;
  }
  try { git(repo, ['worktree', 'remove', '--force', wt], hooksDir); } catch (e) { fs.rmSync(wt, { recursive: true, force: true }); try { git(repo, ['worktree', 'prune'], hooksDir); } catch (e2) { /* ignore */ } }
  const plan = { schema: PLAN_SCHEMA, status: 'branch-prepared', title, branch, commit, repository: repo, files_changed: filesChanged, changes: files.changes, notes, findings, gate_scan: gate, expectations: exp, push: 'never', merge: 'never', deploy: 'never', push_guard: `branch.${branch}.pushRemote=castle-hunter-no-push` };
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'fix-plan.json'), JSON.stringify(plan, null, 2) + '\n');
  fs.writeFileSync(path.join(outDir, 'PR-DESCRIPTION.md'), prDescription(plan));
  return plan;
}

function remediationPlan(findings) {
  const L = ['# Castle Hunter — remediation plan (code changes; no branch prepared)', '', 'These findings need a code or infrastructure change that Castle Hunter does not write automatically.', ''];
  for (const f of findings) {
    L.push(`## ${f.severity} — ${f.title}`, '', `- Host: \`${f.host}\`  Type: \`${f.type}\`  References: ${(f.references || []).join(', ')}`, `- Evidence (redacted): \`${JSON.stringify(f.evidence).slice(0, 400)}\``, `- Fix: ${f.recommendation}`);
    if ((f.reproduction || []).length) { L.push('- Reproduce:', '```sh'); for (const r of f.reproduction) L.push(r); L.push('```'); }
    L.push('');
  }
  return L.join('\n');
}

/**
 * @param {{repo, host, findings, outDir, gateLevel?, skipGateScan?, securityContact?, now?, expectations?}} o
 */
function prepareFixes(o) {
  const repo = path.resolve(o.repo);
  const hooksDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-hunter-nohooks-'));
  const out = { branches: [], plan_only: [], remediation_plan: null, owner_checkout_untouched: null };
  try {
    let top;
    try { top = git(repo, ['rev-parse', '--show-toplevel'], hooksDir); } catch (e) { throw new FixError(`${repo} is not a git work tree`); }
    if (path.resolve(top) !== repo) throw new FixError(`--fix-repo must be the repository root (${top})`);
    const headBefore = git(repo, ['rev-parse', 'HEAD'], hooksDir); const statusBefore = git(repo, ['status', '--porcelain'], hooksDir);
    const mine = o.findings.filter(f => f.host === o.host && f.severity !== 'INFO');
    const slug = o.host.replace(/[^a-z0-9.-]+/gi, '-');
    const used = new Set();
    // 1) vercel.json headers (+ cookies set by vercel.json)
    const hdr = mine.filter(f => f.fix && (f.fix.kind === 'vercel-headers' || f.fix.kind === 'cookie-flags'));
    if (hdr.length) {
      const p = path.join(repo, 'vercel.json');
      const orig = fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null;
      const r = patchVercelJson(orig, hdr);
      if (r.error || !r.changes.length) out.plan_only.push({ group: 'http-headers', reason: r.error || 'vercel.json already carries these headers (the deployed site differs from the repository: check the deployment)' });
      else {
        const notes = ["HSTS includeSubDomains: confirm every subdomain serves HTTPS before merging.", "The enforced CSP baseline does not restrict scripts yet; tune the Report-Only policy, then enforce script-src (Castle Gate's CSP control stays open until then)."];
        if (hdr.some(f => f.fix.kind === 'cookie-flags' && !r.changes.some(c => c.includes(`Set-Cookie ${f.fix.cookie}:`)))) notes.push('Some insecure cookies are created by application code, not vercel.json: see REMEDIATION-PLAN.md.');
        const fixedList = hdr.filter(f => f.fix.kind === 'vercel-headers' || r.changes.some(c => c.includes(`Set-Cookie ${f.fix.cookie}:`)));
        fixedList.forEach(f => used.add(f));
        out.branches.push(prepareBranch({ repo, branch: 'castle-hunter/fix-http-headers', title: `fix(security): HTTP security headers for ${o.host} (Castle Hunter)`, files: { contents: { 'vercel.json': r.text }, allowed: ['vercel.json'], changes: r.changes }, findings: fixedList, notes, outDir: path.join(o.outDir, `fix-http-headers-${slug}`), gateLevel: o.gateLevel || 'C2', skipGateScan: o.skipGateScan, hooksDir, expectations: o.expectations }));
      }
    }
    // 2) security.txt
    const st = mine.filter(f => f.fix && f.fix.kind === 'security-txt');
    if (st.length) {
      if (!o.securityContact) out.plan_only.push({ group: 'security-txt', reason: 'no --security-contact given (a security.txt with a placeholder contact would be worse than none)' });
      else {
        st.forEach(f => used.add(f));
        out.branches.push(prepareBranch({ repo, branch: 'castle-hunter/fix-security-txt', title: `chore(security): publish security.txt for ${o.host} (Castle Hunter)`, files: { contents: { 'public/.well-known/security.txt': securityTxt(o.securityContact, o.now ? o.now() : Date.now()) }, allowed: ['public/.well-known/security.txt'], changes: ['public/.well-known/security.txt added (RFC 9116: Contact, Expires in 180 days)'] }, findings: st, notes: ['Renew Expires before it lapses (Castle Hunter re-checks nightly).'], outDir: path.join(o.outDir, `fix-security-txt-${slug}`), gateLevel: o.gateLevel || 'C2', skipGateScan: o.skipGateScan, hooksDir }));
      }
    }
    // 3) source maps
    const sm = mine.filter(f => f.fix && f.fix.kind === 'sourcemap-build');
    if (sm.length) {
      const r = patchSourceMaps(repo);
      if (r.error) out.plan_only.push({ group: 'source-maps', reason: r.error });
      else {
        sm.forEach(f => used.add(f));
        out.branches.push(prepareBranch({ repo, branch: 'castle-hunter/fix-source-maps', title: `fix(build): stop publishing source maps for ${o.host} (Castle Hunter)`, files: { contents: { [r.file]: r.text }, allowed: [r.file], changes: r.changes }, findings: sm, notes: ['Upload maps privately to your error tracker if you need symbolicated stack traces.'], outDir: path.join(o.outDir, `fix-source-maps-${slug}`), gateLevel: o.gateLevel || 'C2', skipGateScan: o.skipGateScan, hooksDir }));
      }
    }
    const rest = mine.filter(f => !used.has(f));
    if (rest.length) {
      fs.mkdirSync(o.outDir, { recursive: true });
      out.remediation_plan = path.join(o.outDir, `REMEDIATION-PLAN-${slug}.md`);
      fs.writeFileSync(out.remediation_plan, remediationPlan(rest));
    }
    out.owner_checkout_untouched = git(repo, ['rev-parse', 'HEAD'], hooksDir) === headBefore && git(repo, ['status', '--porcelain'], hooksDir) === statusBefore;
    return out;
  } finally {
    fs.rmSync(hooksDir, { recursive: true, force: true });
  }
}

module.exports = { prepareFixes, patchVercelJson, patchSourceMaps, securityTxt, FixError };
