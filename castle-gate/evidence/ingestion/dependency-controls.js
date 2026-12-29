/**
 * Castle Security & Quality Gate — Dependency evidence => CQS controls.
 *
 * MNT-02.2 (Dependency Vulnerability Auditing) from supply_chain_evidence.dependency_audit:
 *   PASS => PASS, FAIL => FAIL, N/A (no dependency manifest) => N/A with that reason,
 *   INCONCLUSIVE / UNEXECUTED / anything else => UNEXECUTED (never PASS).
 *
 * MNT-02.1 (Clean Dependency Tree) — supplements MaintainabilityProbe, which already flags a
 * missing lockfile and "*", "latest" and ">=" ranges in dependencies/devDependencies. This check
 * adds only what the probe does not verify:
 *   - every installed package in package-lock.json / npm-shrinkwrap.json carries an SRI
 *     integrity hash (sha256/384/512; sha1-only is weak) unless it is a workspace link or
 *     bundled, and no package resolves over plain http;
 *   - git dependencies (manifest or lockfile) are pinned to a full commit hash;
 *   - floating specs the probe misses: empty, "x"/"x.x"/"x.x.x", dist-tags ("next", "beta"...),
 *     unbounded ">" ranges, and any floating spec in optionalDependencies.
 * yarn.lock / pnpm-lock.yaml integrity is not verified => UNEXECUTED (never an implicit pass).
 * Symlinked or unreadable lockfiles are never followed => UNEXECUTED.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { unexecuted } = require('./common');

const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
const STRONG_SRI_RE = /^(sha512|sha384|sha256)-[A-Za-z0-9+/]+={0,2}$/;
const ANY_SRI_RE = /^(sha512|sha384|sha256|sha1)-[A-Za-z0-9+/]+={0,2}$/;
const GIT_SPEC_RE = /^(git\+|git:|github:|gitlab:|bitbucket:|gist:)|^[\w.-]+\/[\w.-]+(#.*)?$/;
const PINNED_GIT_RE = /#[0-9a-f]{40}([0-9a-f]{24})?$/i;
const SOURCE = 'CastleLockfileIntegrity';

function mapDependencyAuditToControl(audit) {
  const status = audit && typeof audit.status === 'string' ? audit.status.toUpperCase() : 'UNEXECUTED';
  const reason = (audit && typeof audit.reason === 'string' && audit.reason) ? audit.reason : null;
  const tool = (audit && audit.tool) || null;
  const base = { source_tool: tool || 'castle-gate dependency audit', dependency_audit_status: status };
  if (status === 'PASS') return { ...base, status: 'PASS', details: `Dependency audit PASS${tool ? ` (${tool})` : ''}: ${reason || 'no high/critical advisories'}.` };
  if (status === 'FAIL') return { ...base, status: 'FAIL', details: `Dependency audit FAIL${tool ? ` (${tool})` : ''}: ${reason || 'vulnerable dependencies'}.` };
  if (status === 'N/A') {
    const why = reason || 'No dependency manifest found in the scanned target.';
    return { ...base, status: 'N/A', not_applicable: true, na_reason: why, details: `Dependency audit N/A: ${why}` };
  }
  return unexecuted(`Dependency audit ${status}: ${reason || 'no conclusive result'}; vulnerability auditing is not proven.`, base);
}

function readJsonNoFollow(p) {
  let st;
  try { st = fs.lstatSync(p); } catch (e) { return { missing: true }; }
  if (!st.isFile()) return { error: `${path.basename(p)} is not a regular file (symlinks are not followed)` };
  if (st.size > MAX_LOCKFILE_BYTES) return { error: `${path.basename(p)} exceeds ${MAX_LOCKFILE_BYTES} bytes` };
  try { return { data: JSON.parse(fs.readFileSync(p, 'utf8')) }; } catch (e) { return { error: `${path.basename(p)} is malformed: ${e.message}` }; }
}

/** Floating specs NOT already flagged by MaintainabilityProbe ("*", "latest", ">="). */
function extraFloating(spec, probeCovers) {
  if (typeof spec !== 'string') return 'non-string version spec';
  const s = spec.trim();
  if (probeCovers && (s === '*' || s === 'latest' || s.includes('>='))) return null;
  if (s === '*' || s === 'latest' || s.includes('>=')) return `floating spec "${s}"`;
  if (s === '') return 'empty version spec (any version)';
  if (/^[xX*](\.[xX*]){0,2}$/.test(s)) return `wildcard spec "${s}"`;
  if (/(^|\s)>\s*\d/.test(s) && !/<\s*\d/.test(s)) return `unbounded range "${s}"`;
  if (/^[a-z][a-z0-9._-]*$/i.test(s) && !/^v?\d/.test(s)) return `dist-tag "${s}" (moves without a lockfile change)`;
  return null;
}

/**
 * @param {string} targetDir scanned target
 * @returns {Object|null} MNT-02.1 control, or null when the probe alone decides (no lockfile at all)
 */
function assessLockfileIntegrity(targetDir) {
  const pkgPath = path.join(targetDir, 'package.json');
  const pkg = readJsonNoFollow(pkgPath);
  if (pkg.missing) return { status: 'N/A', not_applicable: true, na_reason: 'No package.json manifest found in the scanned target.', details: 'No package.json manifest: no dependency tree to verify.', source_tool: SOURCE };
  if (pkg.error) return unexecuted(`Dependency tree not verifiable: ${pkg.error}.`, { source_tool: SOURCE });
  const manifest = (pkg.data && typeof pkg.data === 'object') ? pkg.data : {};

  const issues = [];
  for (const [field, probeCovers] of [['dependencies', true], ['devDependencies', true], ['optionalDependencies', false]]) {
    const deps = manifest[field];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, spec] of Object.entries(deps)) {
      if (typeof spec === 'string' && GIT_SPEC_RE.test(spec.trim()) && !/^(npm:|file:|link:|workspace:|https?:)/.test(spec.trim())) {
        if (!PINNED_GIT_RE.test(spec.trim())) issues.push({ file: 'package.json', dependency: name, rule: 'UNPINNED_GIT_DEPENDENCY', description: `${field}.${name}: git dependency "${spec}" is not pinned to a full commit hash.`, severity: 'HIGH' });
        continue;
      }
      if (typeof spec === 'string' && /^(npm:|file:|link:|workspace:|https?:)/.test(spec.trim())) continue;
      const why = extraFloating(spec, probeCovers);
      if (why) issues.push({ file: 'package.json', dependency: name, rule: 'FLOATING_DEPENDENCY_SPEC', description: `${field}.${name}: ${why}.`, severity: 'HIGH' });
    }
  }

  const lockName = ['npm-shrinkwrap.json', 'package-lock.json'].find(n => { try { fs.lstatSync(path.join(targetDir, n)); return true; } catch (e) { return false; } });
  if (!lockName) {
    const other = ['yarn.lock', 'pnpm-lock.yaml'].find(n => fs.existsSync(path.join(targetDir, n)));
    if (other) return unexecuted(`Lockfile integrity not verified: ${other} is not a supported format (package-lock.json / npm-shrinkwrap.json).`, { source_tool: SOURCE, findings: issues });
    // No lockfile at all: MaintainabilityProbe already FAILs MNT-02.1 (MISSING_LOCKFILE).
    return issues.length ? { status: 'FAIL', details: `${issues.length} dependency hygiene issue(s).`, findings: issues, source_tool: SOURCE } : null;
  }
  const lock = readJsonNoFollow(path.join(targetDir, lockName));
  if (lock.error) return unexecuted(`Lockfile integrity not verifiable: ${lock.error}.`, { source_tool: SOURCE, findings: issues });
  const data = lock.data;
  if (!data || typeof data !== 'object' || (typeof data.packages !== 'object' && typeof data.dependencies !== 'object')) {
    return unexecuted(`${lockName} has no "packages"/"dependencies" structure; integrity not verifiable.`, { source_tool: SOURCE, findings: issues });
  }

  const entries = [];
  if (data.packages && typeof data.packages === 'object') {
    for (const [key, entry] of Object.entries(data.packages)) if (key !== '') entries.push([key, entry]);
  } else {
    const walk = (deps, prefix) => {
      for (const [name, entry] of Object.entries(deps || {})) {
        entries.push([`${prefix}${name}`, entry]);
        if (entry && entry.dependencies) walk(entry.dependencies, `${prefix}${name}/node_modules/`);
      }
    };
    walk(data.dependencies, 'node_modules/');
  }

  let checked = 0;
  for (const [key, entry] of entries) {
    if (!entry || typeof entry !== 'object') { issues.push({ file: lockName, dependency: key, rule: 'MALFORMED_LOCK_ENTRY', description: `${key}: malformed lockfile entry.`, severity: 'HIGH' }); continue; }
    if (entry.link === true || entry.inBundle === true || entry.bundled === true) continue;
    const resolved = typeof entry.resolved === 'string' ? entry.resolved : (typeof entry.version === 'string' && /^(git|github:)/.test(entry.version) ? entry.version : null);
    if (resolved && /^file:/.test(resolved)) continue;
    checked++;
    if (resolved && /^(git\+|git:|github:)/.test(resolved)) {
      if (!PINNED_GIT_RE.test(resolved)) issues.push({ file: lockName, dependency: key, rule: 'UNPINNED_GIT_DEPENDENCY', description: `${key}: resolved from git without a full commit hash.`, severity: 'HIGH' });
      continue;
    }
    if (resolved && /^http:\/\//i.test(resolved)) issues.push({ file: lockName, dependency: key, rule: 'INSECURE_RESOLVED_URL', description: `${key}: resolved over plain http.`, severity: 'HIGH' });
    const integrity = typeof entry.integrity === 'string' ? entry.integrity.trim().split(/\s+/) : [];
    if (integrity.length === 0 || !integrity.every(h => ANY_SRI_RE.test(h))) {
      issues.push({ file: lockName, dependency: key, rule: 'MISSING_INTEGRITY_HASH', description: `${key}: no valid SRI integrity hash in ${lockName}.`, severity: 'HIGH' });
    } else if (!integrity.some(h => STRONG_SRI_RE.test(h))) {
      issues.push({ file: lockName, dependency: key, rule: 'WEAK_INTEGRITY_HASH', description: `${key}: only a SHA-1 integrity hash (collision-prone).`, severity: 'MEDIUM' });
    }
  }

  if (issues.length > 0) {
    return { status: 'FAIL', details: `${issues.length} dependency tree integrity issue(s) (${checked} locked package(s) checked in ${lockName}).`, findings: issues.slice(0, 500), source_tool: SOURCE };
  }
  return { status: 'PASS', details: `${checked} locked package(s) in ${lockName} carry SRI integrity hashes; no unpinned git/http or floating specs beyond the probe's checks.`, source_tool: SOURCE };
}

module.exports = {
  mapDependencyAuditToControl,
  assessLockfileIntegrity,
  extraFloating
};
