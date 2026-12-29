/**
 * Castle Gate Monitor — remediation PREP for a vulnerable dependency of a deployed site.
 *
 * What it does (all local, all reviewable):
 *   1. finds the advisory (by OSV/GHSA/CVE id) in the operator's intel and the affected installs in
 *      the clone's lockfile;
 *   2. computes the minimal safe version (smallest fixed version > installed that no known advisory
 *      affects; the installed major line is preferred when it has one);
 *   3. creates a NEW local branch castle-gate/fix-<pkg>-<version> through a temporary `git worktree`
 *      (the owner's checkout, index and current branch are never touched), changing ONLY
 *      package.json / package-lock.json (npm-shrinkwrap.json); repository hooks are disabled for
 *      these git calls and the commit is never signed with the owner's identity;
 *   4. only with --allow-npm runs `npm install <pkg>@<version> --package-lock-only --ignore-scripts`
 *      (no install scripts, no node_modules); otherwise writes a patch plan with the exact commands;
 *   5. runs the Castle Gate scan on the prepared tree and re-checks the advisory against the result;
 *   6. writes remediation-plan.json and PR-DESCRIPTION.md.
 * It NEVER pushes, opens a PR, merges or deploys. As a guard, the branch gets
 * `branch.<name>.pushRemote = castle-gate-no-push` (a bare `git push` on it fails; an explicit
 * `git push origin <branch>` by the owner still works). Opening the draft PR is a separate step
 * the owner approves.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const semver = require('./semver');
const intel = require('./intel');
const { fromLockfile } = require('./sbom');

const PLAN_SCHEMA = 'castle-gate/monitor-remediation/v1';
const ALLOWED_FILES = new Set(['package.json', 'package-lock.json', 'npm-shrinkwrap.json']);
const BIN = path.join(__dirname, '..', '..', 'bin', 'castle-gate.js');

class RemediationError extends Error {}

function git(cwd, args, opts = {}) {
  const hooks = opts.hooksDir;
  const full = ['-c', `core.hooksPath=${hooks}`, '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', '-c', 'core.fsmonitor=false', ...args];
  return execFileSync('git', full, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '' }, timeout: 60000 }).trim();
}

function readJson(p) { return JSON.parse(fs.readFileSync(p, 'utf8')); }
function writeJsonLike(p, data, original) {
  const indent = (/\n(\s+)"/.exec(original) || [null, '  '])[1];
  fs.writeFileSync(p, JSON.stringify(data, null, indent.includes('\t') ? '\t' : indent.length) + (original.endsWith('\n') ? '\n' : ''), 'utf8');
}

function sanitizeForBranch(name) { return name.replace(/^@/, '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, ''); }

function lockName(dir) { return ['npm-shrinkwrap.json', 'package-lock.json'].find(n => fs.existsSync(path.join(dir, n))) || null; }

function affectedInstalls(dir, name, records) {
  const ln = lockName(dir);
  if (!ln) throw new RemediationError('the repository has no package-lock.json / npm-shrinkwrap.json: installed versions are unknown');
  const pkgs = fromLockfile(readJson(path.join(dir, ln))).filter(p => p.name === name);
  return { lock: ln, all: pkgs, affected: pkgs.filter(p => semver.valid(p.version) && records.some(r => intel.recordAffects(r, name, p.version).affected)) };
}

function newSpec(oldSpec, version) {
  const m = /^\s*([~^]|>=|=)?\s*v?\d/.exec(String(oldSpec || ''));
  const prefix = m && m[1] && m[1] !== '>=' ? (m[1] === '=' ? '' : m[1]) : (oldSpec && /^\d/.test(oldSpec.trim()) ? '' : '^');
  return `${prefix}${version}`;
}

function runGateScan(dir, level, outDir) {
  const scanOut = path.join(outDir, 'gate-scan');
  fs.mkdirSync(scanOut, { recursive: true });
  const args = [BIN, 'scan', '--dir', dir, '--level', level, '--offline', '--json', '--output-dir', scanOut];
  const r = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 300000, maxBuffer: 64 * 1024 * 1024, env: { ...process.env } });
  let state = null; let summary = null;
  try {
    const j = JSON.parse(r.stdout);
    state = j.gate_decision ? j.gate_decision.gate_state : null;
    summary = { cqs_score: j.cqs_result && j.cqs_result.summary ? j.cqs_result.summary.cqs_display_score : null, verdict: j.cqs_result && j.cqs_result.summary ? j.cqs_result.summary.final_verdict : null, blockers: (j.gate_decision && j.gate_decision.blockers || []).slice(0, 15).map(b => `[${b.code || b.type}] ${String(b.message || b.details || '').slice(0, 200)}`) };
  } catch (e) { /* stdout not JSON */ }
  fs.writeFileSync(path.join(scanOut, 'scan-stdout.json'), r.stdout || '', 'utf8');
  fs.writeFileSync(path.join(scanOut, 'scan-stderr.log'), r.stderr || '', 'utf8');
  return { command: `castle-gate scan --dir <prepared tree> --level ${level} --offline --json --output-dir ${scanOut}`, exit_code: r.status, gate_state: state, summary, output_dir: scanOut, error: r.error ? String(r.error.message) : null };
}

function prDescription(plan) {
  const a = plan.advisory;
  const lines = [];
  lines.push(`# fix(deps): ${plan.package} ${plan.installed.map(i => i.version).filter((v, i, s) => s.indexOf(v) === i).join(', ')} -> ${plan.target_version} (${a.group_id})`);
  lines.push('');
  lines.push('> Prepared by **Castle Gate monitor** for owner review. Castle Gate did **not** push, open a PR, merge or deploy anything.');
  lines.push('> Opening this as a draft PR, merging and deploying are separate steps that only the owner approves.');
  lines.push('');
  lines.push('## What');
  lines.push(`- Package: \`${plan.package}\` (${plan.change.kind === 'direct-dependency' ? `direct dependency, \`${plan.change.field}\`` : 'transitive dependency, pinned through npm `overrides`'})`);
  lines.push(`- Installed (affected): ${plan.installed.map(i => `\`${i.version}\` at \`${i.path}\``).join(', ')}`);
  lines.push(`- Update to: \`${plan.target_version}\` — the minimal version that fixes this advisory and is not affected by any other advisory in the intel used${plan.same_major ? ' (same major line)' : ' — **MAJOR version change: review breaking changes**'}`);
  lines.push(`- Manifest change: \`${plan.change.from_spec || '(none)'}\` -> \`${plan.change.to_spec}\``);
  lines.push(`- Files changed: ${plan.files_changed.map(f => `\`${f}\``).join(', ')}`);
  lines.push('');
  lines.push('## Why');
  lines.push(`- Advisory: **${a.group_id}** (${a.ids.join(', ')})`);
  if (a.summary) lines.push(`- Summary: ${a.summary}`);
  if (a.cvss) lines.push(`- CVSS: ${a.cvss.score !== null ? a.cvss.score : 'n/a'} (${a.cvss.vector})`);
  if (a.kev) lines.push(`- **CISA KEV: actively exploited** (added ${a.kev.date_added}, due ${a.kev.due_date})`);
  if (a.epss) lines.push(`- EPSS: ${a.epss.epss} (percentile ${a.epss.percentile})`);
  lines.push('');
  lines.push('### Advisory links');
  for (const r of a.references.slice(0, 8)) lines.push(`- ${r}`);
  if (!a.references.length) lines.push(`- https://osv.dev/vulnerability/${encodeURIComponent(a.primary_id)}`);
  lines.push('');
  lines.push('## Castle Gate result on the prepared branch');
  lines.push(`- Lockfile regenerated: ${plan.lockfile_regenerated ? 'yes (`npm install --package-lock-only --ignore-scripts`)' : '**no** (plan mode: run the commands below, then re-run the gate)'}`);
  lines.push(`- Advisory still present in the branch lockfile: ${plan.advisory_resolved_in_lockfile === null ? 'not re-checked' : plan.advisory_resolved_in_lockfile ? 'no — resolved' : '**yes** (lockfile not yet updated)'}`);
  lines.push(`- Gate scan: state \`${plan.gate_scan.gate_state || 'unknown'}\`, exit code ${plan.gate_scan.exit_code}${plan.gate_scan.summary && plan.gate_scan.summary.cqs_score !== null ? `, CQS ${plan.gate_scan.summary.cqs_score}` : ''} (offline scan; dependency audit needs intel at merge time)`);
  if (plan.gate_scan.summary && plan.gate_scan.summary.blockers.length) { lines.push('- Blockers reported:'); for (const b of plan.gate_scan.summary.blockers) lines.push(`  - ${b}`); }
  lines.push('');
  lines.push('## Commands');
  lines.push('```sh');
  for (const c of plan.commands) lines.push(c);
  lines.push('```');
  lines.push('');
  lines.push('## Owner approval required');
  lines.push('- [ ] Review the diff (only manifest/lockfile).');
  lines.push('- [ ] Push the branch and open a **draft** PR (not done by Castle Gate).');
  lines.push('- [ ] CI Castle Gate passes on the PR; merge and deploy through the normal release path.');
  return lines.join('\n') + '\n';
}

/**
 * @param {{repo, advisory, intelSource, level, out?, allowNpm?, kevPath?, epssPath?, osvApiUrl?, npmBin?}} opts
 */
async function prepareRemediation(opts) {
  const repo = path.resolve(opts.repo);
  if (!fs.existsSync(path.join(repo, 'package.json'))) throw new RemediationError(`${repo} has no package.json`);
  const hooksDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-nohooks-'));
  const g = (cwd, args) => git(cwd, args, { hooksDir });
  let top;
  try { top = g(repo, ['rev-parse', '--show-toplevel']); } catch (e) { throw new RemediationError(`${repo} is not a git work tree`); }
  if (path.resolve(top) !== repo) throw new RemediationError(`--repo must be the repository root (${top})`);
  const headBefore = g(repo, ['rev-parse', 'HEAD']);
  const branchBefore = (() => { try { return g(repo, ['symbolic-ref', '--short', 'HEAD']); } catch (e) { return null; } })();
  const statusBefore = g(repo, ['status', '--porcelain']);

  const lock0 = lockName(repo);
  const sbomPkgs = lock0 ? fromLockfile(readJson(path.join(repo, lock0))) : [];
  const loaded = opts.intelSource === 'osv-api' ? await intel.loadOsvApi(sbomPkgs, { apiUrl: opts.osvApiUrl }) : intel.loadOsvDirectory(opts.intelSource);
  const rec = loaded.index.find(opts.advisory);
  if (!rec) throw new RemediationError(`advisory ${opts.advisory} not found in the intel (${loaded.source.kind})`);
  const group = intel.groupIdOf(rec);
  const records = Array.from(loaded.index.byId.values()).filter(r => intel.groupIdOf(r) === group);
  const names = Array.from(new Set(records.flatMap(r => (r.affected || []).filter(a => a.package && a.package.ecosystem === 'npm').map(a => a.package.name))));
  let pkg = null; let inst = null;
  for (const n of names) { const i = affectedInstalls(repo, n, records); if (i.affected.length) { pkg = n; inst = i; break; } }
  const outDir = path.resolve(opts.out || path.join(repo, '..', `castle-gate-remediation-${sanitizeForBranch(group)}`));
  fs.mkdirSync(outDir, { recursive: true });
  const kev = intel.loadKev(opts.kevPath); const epss = intel.loadEpss(opts.epssPath);
  const enrich = pkg ? intel.matchPackages(inst.affected.slice(0, 1), loaded.index, { kev, epss }).matches.find(m => m.group_id === group) : null;
  const advisory = {
    requested: opts.advisory, group_id: group, primary_id: rec.id,
    ids: Array.from(new Set(records.flatMap(r => [r.id].concat(r.aliases || [])))).sort(),
    summary: (rec.summary || rec.details || '').slice(0, 300),
    cvss: enrich ? enrich.cvss : null, kev: enrich ? enrich.kev : null, epss: enrich ? enrich.epss : null,
    references: Array.from(new Set(records.flatMap(r => (r.references || []).map(x => x && x.url)).filter(u => typeof u === 'string' && /^https:\/\//.test(u)))).slice(0, 8)
  };
  if (!pkg) {
    const plan = { schema: PLAN_SCHEMA, status: 'not-affected', advisory, packages_checked: names, message: `No installed version of ${names.join(', ')} in ${lock0} is affected by ${group}.`, push: 'never', merge: 'never', deploy: 'never' };
    fs.writeFileSync(path.join(outDir, 'remediation-plan.json'), JSON.stringify(plan, null, 2) + '\n');
    return { plan, outDir, exitCode: 0 };
  }

  const highest = inst.affected.map(p => p.version).sort(semver.compare).slice(-1)[0];
  const safe = intel.minimalSafeVersion(loaded.index, pkg, highest, records);
  if (!safe.version) {
    const plan = { schema: PLAN_SCHEMA, status: 'no-fix-available', advisory, package: pkg, installed: inst.affected, candidates: safe, message: 'No published version fixes this advisory without being affected by another known advisory.', push: 'never', merge: 'never', deploy: 'never' };
    fs.writeFileSync(path.join(outDir, 'remediation-plan.json'), JSON.stringify(plan, null, 2) + '\n');
    return { plan, outDir, exitCode: 2 };
  }
  const target = safe.version;
  const branch = `castle-gate/fix-${sanitizeForBranch(pkg)}-${target}`;
  try { g(repo, ['check-ref-format', '--branch', branch]); } catch (e) { throw new RemediationError(`cannot build a valid branch name from ${pkg}@${target}`); }
  let exists = true;
  try { g(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`]); } catch (e) { exists = false; }
  if (exists) throw new RemediationError(`branch ${branch} already exists; Castle Gate never overwrites a branch (delete or rename it first)`);

  const manifest0 = readJson(path.join(repo, 'package.json'));
  const field = ['dependencies', 'devDependencies', 'optionalDependencies'].find(f => manifest0[f] && Object.prototype.hasOwnProperty.call(manifest0[f], pkg));
  const direct = !!field && inst.affected.some(p => p.path === `node_modules/${pkg}`);
  const change = direct
    ? { kind: 'direct-dependency', field, from_spec: manifest0[field][pkg], to_spec: newSpec(manifest0[field][pkg], target) }
    : { kind: 'override', field: 'overrides', from_spec: manifest0.overrides && manifest0.overrides[pkg] ? String(manifest0.overrides[pkg]) : null, to_spec: `^${target}` };

  const wt = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-remediate-'));
  fs.rmdirSync(wt);
  let commit = null; let filesChanged = []; let lockRegenerated = false; let resolvedInLock = null; let gate; let npmLog = null;
  g(repo, ['worktree', 'add', '--quiet', '-b', branch, wt, 'HEAD']);
  try {
    g(repo, ['config', `branch.${branch}.pushRemote`, 'castle-gate-no-push']);
    const pj = path.join(wt, 'package.json');
    const original = fs.readFileSync(pj, 'utf8');
    const manifest = JSON.parse(original);
    if (opts.allowNpm) {
      const npm = opts.npmBin || 'npm';
      const npmArgs = direct
        ? ['install', `${pkg}@${target}`, '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', ...(field === 'devDependencies' ? ['--save-dev'] : field === 'optionalDependencies' ? ['--save-optional'] : [])]
        : ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'];
      if (!direct) { manifest.overrides = { ...(manifest.overrides || {}), [pkg]: change.to_spec }; writeJsonLike(pj, manifest, original); }
      const r = spawnSync(npm, npmArgs, { cwd: wt, encoding: 'utf8', timeout: 600000, env: { ...process.env, npm_config_ignore_scripts: 'true' } });
      npmLog = { command: `npm ${npmArgs.join(' ')}`, exit_code: r.status, stderr_tail: String(r.stderr || '').slice(-2000) };
      if (r.status !== 0) throw new RemediationError(`npm failed (exit ${r.status}): ${String(r.stderr || r.error || '').slice(-500)}`);
      lockRegenerated = true;
    } else {
      if (direct) manifest[field][pkg] = change.to_spec;
      else manifest.overrides = { ...(manifest.overrides || {}), [pkg]: change.to_spec };
      writeJsonLike(pj, manifest, original);
    }
    g(wt, ['add', '--', 'package.json'].concat(['package-lock.json', 'npm-shrinkwrap.json'].filter(f => fs.existsSync(path.join(wt, f)))));
    filesChanged = g(wt, ['diff', '--cached', '--name-only']).split('\n').filter(Boolean);
    const extra = filesChanged.filter(f => !ALLOWED_FILES.has(f));
    if (extra.length) throw new RemediationError(`unexpected files changed (${extra.join(', ')}); aborting without committing`);
    if (!filesChanged.length) throw new RemediationError('no manifest change was produced');
    const msg = `fix(deps): ${pkg} -> ${target} (${group})\n\nPrepared by Castle Gate monitor for owner review (${lockRegenerated ? 'lockfile regenerated with --package-lock-only --ignore-scripts' : 'plan mode: lockfile NOT regenerated'}).\nNot pushed, not merged, not deployed.`;
    g(wt, ['-c', 'user.name=Castle Gate Remediation', '-c', 'user.email=castle-gate-remediation@localhost', 'commit', '--quiet', '--no-verify', '-m', msg]);
    commit = g(wt, ['rev-parse', 'HEAD']);
    const after = affectedInstalls(wt, pkg, records);
    resolvedInLock = after.affected.length === 0;
    gate = runGateScan(wt, opts.level, outDir);
  } finally {
    try { g(repo, ['worktree', 'remove', '--force', wt]); } catch (e) { fs.rmSync(wt, { recursive: true, force: true }); try { g(repo, ['worktree', 'prune']); } catch (e2) { /* ignore */ } }
    fs.rmSync(hooksDir, { recursive: true, force: true });
  }
  // The owner's checkout must be exactly as it was.
  const headAfter = git(repo, ['rev-parse', 'HEAD'], { hooksDir: os.devNull });
  const statusAfter = git(repo, ['status', '--porcelain'], { hooksDir: os.devNull });
  const untouched = headAfter === headBefore && statusAfter === statusBefore;

  const installCmd = direct ? `npm install ${pkg}@${target} --package-lock-only --ignore-scripts` : 'npm install --package-lock-only --ignore-scripts';
  const commands = [
    `git -C ${JSON.stringify(repo)} switch ${branch}`,
    ...(lockRegenerated ? [] : [`${installCmd}   # regenerates ${inst.lock} for the manifest change (no install scripts, no node_modules)`, `git add package.json ${inst.lock} && git commit -m ${JSON.stringify(`chore(deps): regenerate lockfile for ${pkg}@${target}`)}`]),
    `castle-gate scan --dir . --level ${opts.level}   # online, so the dependency audit uses current intel`,
    `castle-gate monitor vulns --sbom ${inst.lock} --intel <same intel> ...   # confirm ${group} is gone`,
    `# OWNER-APPROVED STEP (never run by Castle Gate): git push origin ${branch} && gh pr create --draft --head ${branch} --body-file ${JSON.stringify(path.join(outDir, 'PR-DESCRIPTION.md'))}`
  ];
  const plan = {
    schema: PLAN_SCHEMA,
    status: 'branch-prepared',
    mode: opts.allowNpm ? 'npm' : 'plan',
    advisory,
    package: pkg,
    installed: inst.affected.map(p => ({ version: p.version, path: p.path, direct: p.direct })),
    target_version: target,
    same_major: safe.same_major,
    candidates_considered: safe.candidates_considered,
    rejected_still_vulnerable: safe.rejected_still_vulnerable,
    change,
    repository: repo,
    base_commit: headBefore,
    base_branch: branchBefore,
    branch,
    commit,
    files_changed: filesChanged,
    lockfile_regenerated: lockRegenerated,
    advisory_resolved_in_lockfile: resolvedInLock,
    npm: npmLog,
    gate_scan: gate,
    owner_checkout_untouched: untouched,
    commands,
    push: 'never', merge: 'never', deploy: 'never',
    push_guard: `branch.${branch}.pushRemote=castle-gate-no-push`
  };
  fs.writeFileSync(path.join(outDir, 'remediation-plan.json'), JSON.stringify(plan, null, 2) + '\n');
  fs.writeFileSync(path.join(outDir, 'PR-DESCRIPTION.md'), prDescription(plan));
  const exitCode = lockRegenerated && resolvedInLock && gate && gate.gate_state === 'PASSED' ? 0 : 2;
  return { plan, outDir, exitCode };
}

module.exports = { prepareRemediation, RemediationError, newSpec, sanitizeForBranch };
