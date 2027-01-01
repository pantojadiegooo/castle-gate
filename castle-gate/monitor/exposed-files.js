/**
 * Castle Gate Monitor — publicly downloadable sensitive files, opt-in `check_exposed_files`.
 *
 * A short fixed list of paths (plus `<script>.map` for up to 3 same-origin scripts already listed in
 * the observed DOM) is requested with single GETs through the live probe's fetchOnce: no redirect
 * is followed, every request counts against the observation's shared budget and deadline.
 *
 * A file is reported ONLY when its body matches a content signature for that file type. A bare 200
 * proves nothing (single-page apps and catch-all routes answer 200 with their HTML shell for every
 * path), so status codes alone never alert. The body is never stored: the observation keeps the
 * path, status, length and the SHA-256 of the first 4 KB, plus the name of the signature matched.
 *
 * Signatures for .env, .git/HEAD, .DS_Store, backup.zip and server-status are reused from Castle
 * Hunter (castle-gate/hunter/checks.js SENSITIVE_PATHS) so both tools agree on what "exposed" means.
 */

'use strict';

const crypto = require('crypto');
const live = require('../evidence/live/live-site-probe');
const { SENSITIVE_PATHS } = require('../hunter/checks');

const I = live.internals;
const HASH_PREFIX_BYTES = 4096;
const MAX_SOURCE_MAPS = 3;
const isHtml = (t) => /<(!doctype html|html|head|body)[\s>]/i.test(String(t).slice(0, 2048));
const hunterSig = (p) => { const s = SENSITIVE_PATHS.find(x => x.path === p); if (!s) throw new Error(`hunter signature for ${p} missing`); return s.validate; };

/** [path, kind, severity, validate(buffer, text)] — severity reflects what the file gives away. */
const PROBES = Object.freeze([
  { path: '/.env', kind: 'dotenv', severity: 'CRITICAL', validate: hunterSig('/.env') },
  { path: '/.git/HEAD', kind: 'git-repository', severity: 'CRITICAL', validate: hunterSig('/.git/HEAD') },
  { path: '/.aws/credentials', kind: 'aws-credentials', severity: 'CRITICAL', validate: (b, t) => !isHtml(t) && /^\s*\[[^\]\n]{1,64}\]\s*$/m.test(t) && /^\s*aws_(access_key_id|secret_access_key|session_token)\s*=/mi.test(t) },
  { path: '/wp-config.php.bak', kind: 'wordpress-config-backup', severity: 'CRITICAL', validate: (b, t) => /<\?php/.test(t) && /define\s*\(\s*['"](DB_PASSWORD|DB_USER|AUTH_KEY|DB_NAME)['"]/.test(t) },
  { path: '/.svn/entries', kind: 'svn-repository', severity: 'CRITICAL', validate: (b, t) => !isHtml(t) && (/^(8|9|10|11|12)\s*\r?\n/.test(t) && /\r?\ndir\r?\n/.test(t.slice(0, 4096))) },
  { path: '/backup.zip', kind: 'backup-archive', severity: 'CRITICAL', validate: hunterSig('/backup.zip') },
  { path: '/phpinfo.php', kind: 'phpinfo', severity: 'HIGH', validate: (b, t) => /<title>\s*(PHP \d[^<]*- )?phpinfo\(\)\s*<\/title>/i.test(t) || (/PHP Version \d/.test(t) && /<td class="e">\s*System\s*<\/td>/i.test(t)) },
  { path: '/server-status', kind: 'apache-server-status', severity: 'MEDIUM', validate: hunterSig('/server-status') },
  { path: '/.DS_Store', kind: 'ds-store', severity: 'LOW', validate: hunterSig('/.DS_Store') }
]);

const SOURCE_MAP = { kind: 'source-map', severity: 'MEDIUM', validate: (b, t) => { let j = null; try { j = JSON.parse(t); } catch (e) { return false; } return !!j && j.version === 3 && typeof j.mappings === 'string' && Array.isArray(j.sources); } };

/** `<src>.map` paths of same-origin scripts listed in the observed DOM (first MAX_SOURCE_MAPS). */
function sourceMapPaths(pages, origin) {
  const out = [];
  for (const pg of pages || []) {
    if (!pg.dom) continue;
    for (const s of pg.dom.scripts || []) {
      let u; try { u = new URL(s.src); } catch (e) { continue; }
      if (u.origin !== origin || !/\.m?js$/i.test(u.pathname)) continue;
      const p = `${u.pathname}.map`;
      if (!out.includes(p)) out.push(p);
      if (out.length >= MAX_SOURCE_MAPS) return out;
    }
  }
  return out;
}

async function observeExposedFiles(ctx, pages) {
  const targets = PROBES.map(p => ({ ...p })).concat(sourceMapPaths(pages, ctx.site.origin).map(p => ({ path: p, ...SOURCE_MAP })));
  const checks = [];
  for (const t of targets) {
    const r = await I.fetchOnce(ctx, { scheme: 'https', path: t.path, label: `exposed-file ${t.path}`, accept: '*/*' });
    const e = r.entry;
    const rec = { path: t.path, kind: t.kind, severity: t.severity };
    if (e.error) { rec.status = null; rec.unexecuted = `${e.error.code}: ${e.error.message}`; checks.push(rec); continue; }
    rec.status = e.status;
    rec.length = r.body ? r.body.length : e.body_bytes || 0;
    if (e.status === 200 && r.body && r.body.length) {
      rec.first_4k_sha256 = crypto.createHash('sha256').update(r.body.subarray(0, HASH_PREFIX_BYTES)).digest('hex');
      let matched = false;
      try { matched = !!t.validate(r.body, r.body.toString('utf8')); } catch (err) { matched = false; }
      rec.signature_matched = matched;
    } else rec.signature_matched = false;
    checks.push(rec);
  }
  const ran = checks.filter(c => !c.unexecuted);
  let coverage;
  if (ran.length === checks.length) coverage = `EXECUTED (${checks.length} path(s))`;
  else if (ran.length) coverage = `PARTIAL: ${ran.length}/${checks.length} path(s) checked; UNEXECUTED: ${checks.filter(c => c.unexecuted).map(c => `${c.path} (${c.unexecuted.split(':')[0]})`).join(', ')}`;
  else coverage = `UNEXECUTED: no path could be requested (${checks[0] ? checks[0].unexecuted.split(':')[0] : 'none'})`;
  return { observation: { status: ran.length ? 'OBSERVED' : 'UNEXECUTED', checks }, coverage };
}

function evaluateExposedFiles(base, cur, add) {
  const x = cur.exposed_files;
  if (!x || x.status !== 'OBSERVED') return;
  for (const c of x.checks) {
    if (!c.signature_matched) continue;
    add({ type: 'exposed-file', severity: c.severity, subject: c.path, title: `${c.path} is publicly downloadable from ${cur.site_host} (${c.kind} content signature matched)`, evidence: { path: c.path, kind: c.kind, status: c.status, length: c.length, first_4k_sha256: c.first_4k_sha256 }, standards: ['CQS SEC-05.1', 'OWASP WSTG-CONF-04', 'CWE-538'], action: `Remove ${c.path} from the published output, block dot-files/backups at the edge, and rotate every secret it may have contained.` });
  }
}

module.exports = { observeExposedFiles, evaluateExposedFiles, sourceMapPaths, PROBES, HASH_PREFIX_BYTES };
