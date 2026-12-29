/**
 * Castle Security & Quality Gate — License Compliance Native Probe
 *
 * Resolves the declared license of every npm dependency of the scanned project and evaluates
 * it against an OPERATOR policy (allow / deny / unknown handling, per-package exceptions).
 *
 * Data sources, in order (all read as data, nothing is executed or required):
 *   1. package-lock.json `packages[*].license` (npm >= 7 copies it from package.json)
 *   2. node_modules/<pkg>/package.json `license` / legacy `licenses` — only if that file is
 *      present inside the scanned tree (symlinks must stay inside the workspace)
 *   3. otherwise the license is UNKNOWN (a policy decision, default: deny for production deps)
 *
 * SPDX expressions (`MIT OR Apache-2.0`, `(BSD-3-Clause AND MIT)`, `GPL-2.0-only WITH
 * Classpath-exception-2.0`, `Apache-2.0+`) are parsed by a small recursive-descent parser:
 * OR is satisfied when any branch is allowed, AND only when every operand is allowed.
 *
 * Policy (castle-gate/license-policy/v1), operator-supplied, NEVER read from the scanned tree:
 *   {
 *     "allow":   ["MIT", "Apache-2.0", ...],          // SPDX ids; "*" suffix = prefix match
 *     "deny":    ["AGPL-*", "SSPL-1.0", "BUSL-*"],
 *     "unknown": "deny" | "warn" | "allow",             // production deps (default deny)
 *     "unlisted": "deny" | "warn" | "allow",            // neither allowed nor denied (default warn)
 *     "dev_dependencies": "enforce" | "warn" | "ignore", // default warn
 *     "exceptions": [{ "package": "name", "version": "1.2.3"?, "reason": "...", "expires": "YYYY-MM-DD" }]
 *   }
 *
 * CQS mapping: a production dependency whose license is DENIED (or unknown under
 * unknown=deny) => MNT-02.1 (Dependency Hygiene) FAIL. The probe never emits PASS for that
 * control. Full results go to gate_evidence.license_compliance (with the policy SHA-256).
 *
 * Written from scratch for Castle Gate. Policy semantics informed by Dependency-Track license
 * policies (Apache-2.0), ScanCode/licensee (Apache-2.0/MIT) and GitHub dependency-review license
 * policies — ideas only, no code copied.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { BaseAnalyzer } = require('./base-analyzer');
const { validatePathWithinWorkspace } = require('./security-guard');
const { canonicalize } = require('../crypto/canonicalizer');

const PROBE_NAME = 'CastleLicenseComplianceProbe';
const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
const MAX_PACKAGES = 20000;

const DEFAULT_LICENSE_POLICY = Object.freeze({
  schema: 'castle-gate/license-policy/v1',
  allow: ['MIT', 'MIT-0', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0', 'Unlicense', 'Zlib', 'BlueOak-1.0.0'],
  deny: ['AGPL-*', 'SSPL-*', 'BUSL-*', 'Elastic-2.0', 'Commons-Clause', 'PolyForm-*', 'CC-BY-NC-*', 'SUL-*', 'UNLICENSED'],
  unknown: 'deny',
  unlisted: 'warn',
  dev_dependencies: 'warn',
  exceptions: []
});

const DECISIONS = ['deny', 'warn', 'allow'];
const DEV_MODES = ['enforce', 'warn', 'ignore'];

/** Common non-SPDX spellings seen in package.json files. */
const LICENSE_ALIASES = {
  'apache 2.0': 'Apache-2.0', 'apache2': 'Apache-2.0', 'apache-2': 'Apache-2.0', 'apache 2': 'Apache-2.0',
  'apache license 2.0': 'Apache-2.0', 'apache license, version 2.0': 'Apache-2.0', 'apache-2.0': 'Apache-2.0',
  'mit license': 'MIT', 'mit/x11': 'MIT', 'expat': 'MIT',
  'bsd': 'BSD-2-Clause', 'bsd-2': 'BSD-2-Clause', 'new bsd': 'BSD-3-Clause', 'bsd-3': 'BSD-3-Clause', 'simplified bsd': 'BSD-2-Clause',
  'isc license': 'ISC', 'public domain': 'Unlicense', 'wtfpl': 'WTFPL', 'cc0': 'CC0-1.0',
  'gplv2': 'GPL-2.0-only', 'gplv3': 'GPL-3.0-only', 'gpl-2.0': 'GPL-2.0-only', 'gpl-3.0': 'GPL-3.0-only',
  'lgplv3': 'LGPL-3.0-only', 'lgpl-3.0': 'LGPL-3.0-only', 'lgpl-2.1': 'LGPL-2.1-only',
  'agplv3': 'AGPL-3.0-only', 'agpl-3.0': 'AGPL-3.0-only', 'agpl': 'AGPL-3.0-only',
  'mpl-2.0': 'MPL-2.0', 'mpl 2.0': 'MPL-2.0', 'unlicensed': 'UNLICENSED', 'proprietary': 'UNLICENSED'
};

class LicensePolicyError extends Error {
  constructor(msg) { super(msg); this.name = 'LicensePolicyError'; }
}

// ---------------------------------------------------------------------------------------------
// SPDX expression parsing
// ---------------------------------------------------------------------------------------------

function tokenize(expr) {
  const tokens = [];
  const re = /\s*(\(|\)|[A-Za-z0-9.\-:+]+)\s*/g;
  let m;
  let pos = 0;
  while (pos < expr.length) {
    re.lastIndex = pos;
    m = re.exec(expr);
    if (!m || m.index !== pos) throw new Error(`Invalid character in SPDX expression at ${pos}`);
    tokens.push(m[1]);
    pos = re.lastIndex;
  }
  return tokens;
}

/**
 * Parses an SPDX license expression into a tree:
 *   { type: 'license', id, plus, exception } | { type: 'and'|'or', left, right }
 * Throws on malformed input.
 */
function parseSpdxExpression(expr) {
  if (typeof expr !== 'string' || expr.trim() === '') throw new Error('Empty SPDX expression');
  if (expr.length > 1000) throw new Error('SPDX expression too long');
  const tokens = tokenize(expr.trim());
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];
  const kw = (t, k) => typeof t === 'string' && t.toUpperCase() === k;

  function parseOr() {
    let left = parseAnd();
    while (kw(peek(), 'OR')) { next(); left = { type: 'or', left, right: parseAnd() }; }
    return left;
  }
  function parseAnd() {
    let left = parseAtom();
    while (kw(peek(), 'AND')) { next(); left = { type: 'and', left, right: parseAtom() }; }
    return left;
  }
  function parseAtom() {
    const t = next();
    if (t === undefined) throw new Error('Unexpected end of SPDX expression');
    if (t === '(') {
      const inner = parseOr();
      if (next() !== ')') throw new Error('Missing ")" in SPDX expression');
      return inner;
    }
    if (t === ')' || kw(t, 'AND') || kw(t, 'OR') || kw(t, 'WITH')) throw new Error(`Unexpected "${t}" in SPDX expression`);
    let id = t;
    let plus = false;
    if (id.endsWith('+')) { plus = true; id = id.slice(0, -1); }
    let exception = null;
    if (kw(peek(), 'WITH')) { next(); exception = next(); if (!exception || exception === '(' || exception === ')') throw new Error('Missing exception after WITH'); }
    return { type: 'license', id, plus, exception };
  }
  const tree = parseOr();
  if (i !== tokens.length) throw new Error(`Unexpected "${tokens[i]}" in SPDX expression`);
  return tree;
}

/** Normalizes the many shapes of package.json license metadata to an SPDX-ish string or null. */
function normalizeLicenseField(license, licenses) {
  let value = null;
  if (typeof license === 'string') value = license;
  else if (license && typeof license === 'object' && typeof license.type === 'string') value = license.type;
  else if (Array.isArray(licenses) && licenses.length > 0) {
    const ids = licenses.map(l => (typeof l === 'string' ? l : (l && typeof l.type === 'string' ? l.type : null))).filter(Boolean);
    if (ids.length > 0) value = ids.length === 1 ? ids[0] : `(${ids.join(' OR ')})`;
  }
  if (value === null) return null;
  value = value.trim();
  if (value === '' || /^see license in\b/i.test(value) || /^custom\b/i.test(value)) return null;
  const alias = LICENSE_ALIASES[value.toLowerCase()];
  if (alias) return alias;
  return value.replace(/\*$/, ''); // "MIT*" (guessed by old tooling) -> MIT
}

function matchesPattern(id, pattern) {
  const a = id.toLowerCase();
  const p = String(pattern).toLowerCase();
  if (p.endsWith('*')) return a.startsWith(p.slice(0, -1));
  return a === p;
}

/** Decision for one license id: 'allow' | 'deny' | 'unlisted'. */
function decideId(id, policy) {
  // Deprecated bare GPL-family ids (GPL-3.0) are treated like their -only form.
  const canonical = LICENSE_ALIASES[id.toLowerCase()] || id;
  if (policy.deny.some(p => matchesPattern(canonical, p) || matchesPattern(id, p))) return 'deny';
  if (policy.allow.some(p => matchesPattern(canonical, p) || matchesPattern(id, p))) return 'allow';
  return 'unlisted';
}

const RANK = { allow: 2, unlisted: 1, deny: 0 };
/** Evaluates a parsed expression: OR picks the best branch, AND the worst operand. */
function evaluateTree(node, policy) {
  if (node.type === 'license') {
    const d = decideId(node.id, policy);
    return { decision: d, ids: [node.id + (node.plus ? '+' : '') + (node.exception ? ` WITH ${node.exception}` : '')] };
  }
  const l = evaluateTree(node.left, policy);
  const r = evaluateTree(node.right, policy);
  if (node.type === 'or') return RANK[l.decision] >= RANK[r.decision] ? l : r;
  return { decision: RANK[l.decision] <= RANK[r.decision] ? l.decision : r.decision, ids: l.ids.concat(r.ids) };
}

/**
 * Evaluates a license string against a policy.
 * @returns {{ decision: 'allow'|'deny'|'unlisted'|'unknown'|'invalid', expression: string|null, chosen: string[] }}
 */
function evaluateLicense(licenseString, policy) {
  if (licenseString === null || licenseString === undefined) return { decision: 'unknown', expression: null, chosen: [] };
  let tree;
  try { tree = parseSpdxExpression(licenseString); } catch (e) {
    // Not an SPDX expression: try the whole string as one id (e.g. "Apache License 2.0").
    const alias = LICENSE_ALIASES[licenseString.toLowerCase()];
    if (alias) return { decision: decideId(alias, policy), expression: alias, chosen: [alias] };
    return { decision: 'invalid', expression: licenseString, chosen: [] };
  }
  const r = evaluateTree(tree, policy);
  return { decision: r.decision, expression: licenseString, chosen: r.ids };
}

// ---------------------------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------------------------

function validatePolicy(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new LicensePolicyError('License policy must be a JSON object.');
  const allowedKeys = new Set(['schema', 'allow', 'deny', 'unknown', 'unlisted', 'dev_dependencies', 'exceptions', 'description']);
  for (const k of Object.keys(input)) if (!allowedKeys.has(k)) throw new LicensePolicyError(`Unknown license policy key "${k}".`);
  if (input.schema !== undefined && input.schema !== 'castle-gate/license-policy/v1') throw new LicensePolicyError(`Unsupported license policy schema "${input.schema}".`);
  const listOf = (k) => {
    if (input[k] === undefined) return DEFAULT_LICENSE_POLICY[k].slice();
    if (!Array.isArray(input[k]) || input[k].some(x => typeof x !== 'string' || x.trim() === '' || x.length > 100)) throw new LicensePolicyError(`"${k}" must be an array of SPDX ids/patterns.`);
    return input[k].map(s => s.trim());
  };
  const oneOf = (k, values) => {
    if (input[k] === undefined) return DEFAULT_LICENSE_POLICY[k];
    if (!values.includes(input[k])) throw new LicensePolicyError(`"${k}" must be one of: ${values.join(', ')}.`);
    return input[k];
  };
  const exceptions = input.exceptions === undefined ? [] : input.exceptions;
  if (!Array.isArray(exceptions)) throw new LicensePolicyError('"exceptions" must be an array.');
  for (const ex of exceptions) {
    if (!ex || typeof ex !== 'object' || typeof ex.package !== 'string' || ex.package === '') throw new LicensePolicyError('Each exception needs a "package" name.');
    if (typeof ex.reason !== 'string' || ex.reason.trim().length < 5) throw new LicensePolicyError(`Exception for "${ex.package}" needs a "reason".`);
    if (typeof ex.expires !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(ex.expires) || Number.isNaN(Date.parse(ex.expires + 'T00:00:00Z'))) {
      throw new LicensePolicyError(`Exception for "${ex.package}" needs "expires" as YYYY-MM-DD (exceptions are time-boxed).`);
    }
    if (ex.version !== undefined && typeof ex.version !== 'string') throw new LicensePolicyError(`Exception "version" for "${ex.package}" must be a string.`);
  }
  const policy = {
    schema: 'castle-gate/license-policy/v1',
    allow: listOf('allow'),
    deny: listOf('deny'),
    unknown: oneOf('unknown', DECISIONS),
    unlisted: oneOf('unlisted', DECISIONS),
    dev_dependencies: oneOf('dev_dependencies', DEV_MODES),
    exceptions: exceptions.map(e => ({ package: e.package, version: e.version || null, reason: e.reason, expires: e.expires }))
  };
  for (const a of policy.allow) {
    if (policy.deny.some(d => matchesPattern(a, d))) throw new LicensePolicyError(`License "${a}" is both allowed and denied.`);
  }
  return policy;
}

/**
 * Loads an operator license policy file. Refuses a file inside the scanned tree: a repository
 * must not be able to loosen its own license gate.
 */
function loadLicensePolicy(policyPath, scanRoot) {
  const abs = path.resolve(policyPath);
  let realPolicy;
  try { realPolicy = fs.realpathSync(abs); } catch (e) { throw new LicensePolicyError(`License policy not found: ${policyPath}`); }
  if (scanRoot) {
    let realRoot = path.resolve(scanRoot);
    try { realRoot = fs.realpathSync(realRoot); } catch (e) { /* keep */ }
    const rel = path.relative(realRoot, realPolicy);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
      throw new LicensePolicyError('License policy must be an operator file outside the scanned repository.');
    }
  }
  const st = fs.statSync(realPolicy);
  if (!st.isFile() || st.size > 1024 * 1024) throw new LicensePolicyError('License policy must be a regular JSON file under 1 MiB.');
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(realPolicy, 'utf8')); } catch (e) { throw new LicensePolicyError(`License policy is not valid JSON: ${e.message}`); }
  return validatePolicy(parsed);
}

function policyDigest(policy) {
  return crypto.createHash('sha256').update(canonicalize(policy), 'utf8').digest('hex');
}

// ---------------------------------------------------------------------------------------------
// Dependency inventory
// ---------------------------------------------------------------------------------------------

/**
 * Reads the npm dependency inventory of a project from its lockfile (v1, v2, v3).
 * @returns {{ lockfile: string|null, lockfileVersion: number|null, packages: Array<Object>, errors: string[] }}
 */
function readNpmInventory(root, readFile) {
  const lockRel = fs.existsSync(path.join(root, 'npm-shrinkwrap.json')) ? 'npm-shrinkwrap.json' : 'package-lock.json';
  const lockAbs = path.join(root, lockRel);
  const result = { lockfile: null, lockfileVersion: null, packages: [], errors: [], root_license: null, root_name: null, root_version: null };
  try {
    const pkg = JSON.parse(readFile(path.join(root, 'package.json')) || 'null');
    if (pkg && typeof pkg === 'object') {
      result.root_license = normalizeLicenseField(pkg.license, pkg.licenses);
      result.root_name = typeof pkg.name === 'string' ? pkg.name : null;
      result.root_version = typeof pkg.version === 'string' ? pkg.version : null;
    }
  } catch (e) { /* manifest problems are reported by the maintainability probe */ }
  if (!fs.existsSync(lockAbs)) return result;
  const text = readFile(lockAbs, MAX_LOCKFILE_BYTES);
  if (text === null) { result.errors.push(`${lockRel} could not be read`); return result; }
  let lock;
  try { lock = JSON.parse(text); } catch (e) { result.errors.push(`${lockRel} is not valid JSON: ${e.message}`); return result; }
  result.lockfile = lockRel;
  result.lockfileVersion = typeof lock.lockfileVersion === 'number' ? lock.lockfileVersion : null;

  if (lock.packages && typeof lock.packages === 'object') {
    for (const [p, info] of Object.entries(lock.packages)) {
      if (p === '' || !info || typeof info !== 'object') continue;
      if (info.link === true) continue; // workspace symlink: the target entry is listed separately
      if (!p.includes('node_modules/')) continue; // workspace package sources (not third-party)
      const name = typeof info.name === 'string' ? info.name : p.slice(p.lastIndexOf('node_modules/') + 'node_modules/'.length);
      result.packages.push({
        path: p,
        name,
        version: typeof info.version === 'string' ? info.version : null,
        resolved: typeof info.resolved === 'string' ? info.resolved : null,
        integrity: typeof info.integrity === 'string' ? info.integrity : null,
        license_raw: info.license !== undefined ? info.license : undefined,
        dev: info.dev === true,
        optional: info.optional === true || info.devOptional === true,
        dev_optional: info.devOptional === true,
        has_install_script: info.hasInstallScript === true,
        dependencies: info.dependencies && typeof info.dependencies === 'object' ? Object.keys(info.dependencies) : [],
        optional_dependencies: info.optionalDependencies && typeof info.optionalDependencies === 'object' ? Object.keys(info.optionalDependencies) : []
      });
      if (result.packages.length > MAX_PACKAGES) { result.errors.push(`more than ${MAX_PACKAGES} packages in lockfile`); break; }
    }
  } else if (lock.dependencies && typeof lock.dependencies === 'object') {
    // lockfileVersion 1: nested dependencies, no license field.
    const walk = (deps, prefix, depth) => {
      if (depth > 64) return;
      for (const [name, info] of Object.entries(deps)) {
        if (!info || typeof info !== 'object') continue;
        const p = `${prefix}node_modules/${name}`;
        result.packages.push({
          path: p, name, version: typeof info.version === 'string' ? info.version : null,
          resolved: typeof info.resolved === 'string' ? info.resolved : null,
          integrity: typeof info.integrity === 'string' ? info.integrity : null,
          license_raw: undefined, dev: info.dev === true, optional: info.optional === true, dev_optional: false,
          has_install_script: false,
          dependencies: info.requires && typeof info.requires === 'object' ? Object.keys(info.requires) : [],
          optional_dependencies: []
        });
        if (result.packages.length > MAX_PACKAGES) { result.errors.push(`more than ${MAX_PACKAGES} packages in lockfile`); return; }
        if (info.dependencies && typeof info.dependencies === 'object') walk(info.dependencies, `${p}/`, depth + 1);
      }
    };
    walk(lock.dependencies, '', 0);
  }
  return result;
}

/** Reads node_modules/<path>/package.json from the scanned tree (if present) for its license. */
function installedLicense(root, pkgPath, readFile) {
  const abs = path.join(root, pkgPath, 'package.json');
  if (!fs.existsSync(abs)) return { found: false };
  const containment = validatePathWithinWorkspace(root, abs);
  if (!containment.safe) return { found: false, escaped: true };
  const text = readFile(abs, 1024 * 1024);
  if (text === null) return { found: false };
  try {
    const pkg = JSON.parse(text);
    return { found: true, license: normalizeLicenseField(pkg.license, pkg.licenses) };
  } catch (e) {
    return { found: false };
  }
}

function exceptionFor(policy, name, version, now) {
  for (const ex of policy.exceptions) {
    if (ex.package !== name) continue;
    if (ex.version && ex.version !== version) continue;
    const expired = Date.parse(ex.expires + 'T23:59:59Z') < now;
    return { ...ex, expired };
  }
  return null;
}

/**
 * Evaluates a project's dependencies against a license policy.
 * @returns {Object} { evidence, findings, deny_findings }
 */
function evaluateProjectLicenses(root, policy, readFile, now = Date.now()) {
  const inv = readNpmInventory(root, readFile);
  const results = [];
  const findings = [];
  const counts = { allow: 0, warn: 0, deny: 0, excepted: 0 };
  const licenseHistogram = {};

  for (const pkg of inv.packages) {
    let license = normalizeLicenseField(pkg.license_raw, undefined);
    let source = pkg.license_raw !== undefined ? 'lockfile' : null;
    if (license === null) {
      const inst = installedLicense(root, pkg.path, readFile);
      if (inst.found && inst.license) { license = inst.license; source = 'installed-package.json'; }
    }
    const production = !pkg.dev;
    const ev = evaluateLicense(license, policy);
    let decision;
    if (ev.decision === 'allow') decision = 'allow';
    else if (ev.decision === 'deny') decision = 'deny';
    else if (ev.decision === 'unknown' || ev.decision === 'invalid') decision = policy.unknown;
    else decision = policy.unlisted;

    if (!production) {
      if (policy.dev_dependencies === 'ignore') decision = 'allow';
      else if (policy.dev_dependencies === 'warn' && decision === 'deny') decision = 'warn';
    }

    let exception = null;
    if (decision !== 'allow') {
      exception = exceptionFor(policy, pkg.name, pkg.version, now);
      if (exception && !exception.expired) { decision = 'allow'; counts.excepted++; }
    }
    counts[decision]++;
    const key = license || 'UNKNOWN';
    licenseHistogram[key] = (licenseHistogram[key] || 0) + 1;

    results.push({ name: pkg.name, version: pkg.version, path: pkg.path, license, source, production, decision });
    if (decision !== 'allow') {
      const reason = ev.decision === 'deny' ? `license "${ev.chosen.join(' AND ') || license}" is on the deny list`
        : ev.decision === 'unknown' ? 'no license metadata in the lockfile or installed package.json'
        : ev.decision === 'invalid' ? `license "${license}" is not a valid SPDX expression`
        : `license "${license}" is neither allowed nor denied by policy`;
      findings.push({
        file: inv.lockfile || 'package.json',
        rule: `LICENSE_${decision.toUpperCase()}`,
        package: pkg.name,
        version: pkg.version,
        path: pkg.path,
        license: license,
        production,
        decision,
        severity: decision === 'deny' ? 'HIGH' : 'LOW',
        description: `${pkg.name}@${pkg.version || '?'} (${production ? 'production' : 'dev'}): ${reason}${exception && exception.expired ? ` (exception expired ${exception.expires})` : ''}.`,
        cqs_control_id: decision === 'deny' ? 'MNT-02.1' : null
      });
    }
  }

  findings.sort((a, b) => (a.decision === b.decision ? 0 : a.decision === 'deny' ? -1 : 1) || a.package.localeCompare(b.package));
  const evidence = {
    schema: 'castle-gate/license-compliance/v1',
    lockfile: inv.lockfile,
    lockfile_version: inv.lockfileVersion,
    project_license: inv.root_license,
    packages_evaluated: results.length,
    decisions: counts,
    licenses: Object.keys(licenseHistogram).sort().map(k => ({ license: k, count: licenseHistogram[k] })),
    policy_sha256: policyDigest(policy),
    policy_source: policy.__source || 'default',
    errors: inv.errors,
    denied: findings.filter(f => f.decision === 'deny').slice(0, 100).map(f => ({ package: f.package, version: f.version, license: f.license, production: f.production }))
  };
  return { evidence, findings, results, inventory: inv };
}

class LicenseComplianceProbe extends BaseAnalyzer {
  constructor() {
    super(PROBE_NAME, '1.0.0');
  }

  analyze(targetDir, options = {}) {
    let root;
    try { root = fs.realpathSync(path.resolve(targetDir)); } catch (e) { root = path.resolve(targetDir); }
    if (!fs.existsSync(path.join(root, 'package.json')) && !fs.existsSync(path.join(root, 'package-lock.json'))) {
      return { scanned_files_count: 0, controls: {}, gate_evidence: {}, findings: [] };
    }

    let policy;
    let source = 'default';
    if (options.licensePolicy && typeof options.licensePolicy === 'object') { policy = validatePolicy(options.licensePolicy); source = 'operator-object'; }
    else if (typeof options.licensePolicyPath === 'string' && options.licensePolicyPath !== '') { policy = loadLicensePolicy(options.licensePolicyPath, root); source = 'operator-file'; }
    else policy = validatePolicy({});
    Object.defineProperty(policy, '__source', { value: source, enumerable: false });

    const readFile = (abs, max) => this.safeReadFile(abs, max);
    const { evidence, findings } = evaluateProjectLicenses(root, policy, readFile, options.now || Date.now());
    const errors = evidence.errors.length > 0 ? evidence.errors.map(e => `License inventory incomplete: ${e}`) : [];

    const controls = {};
    const denied = findings.filter(f => f.decision === 'deny');
    if (denied.length > 0) {
      controls['MNT-02.1'] = {
        status: 'FAIL',
        details: `${denied.length} dependency license(s) denied by the operator license policy (${denied.filter(f => f.production).length} production).`,
        findings: denied.map(f => ({ file: f.file, rule: f.rule, description: f.description, severity: f.severity, package: f.package, license: f.license }))
      };
    }
    return {
      scanned_files_count: evidence.lockfile ? 1 : 0,
      controls,
      gate_evidence: { license_compliance: evidence },
      findings,
      errors
    };
  }
}

module.exports = {
  LicenseComplianceProbe,
  DEFAULT_LICENSE_POLICY,
  LicensePolicyError,
  parseSpdxExpression,
  evaluateLicense,
  normalizeLicenseField,
  validatePolicy,
  loadLicensePolicy,
  evaluateProjectLicenses,
  readNpmInventory,
  policyDigest
};
