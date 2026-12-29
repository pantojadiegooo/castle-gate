/**
 * Castle Gate Monitor — deployed-package inventory from package-lock.json / npm-shrinkwrap.json
 * (lockfile v1, v2, v3) or a CycloneDX JSON SBOM (components with pkg:npm purls).
 * Symlinks are not followed; oversize or malformed input is an error (never "no packages").
 */

'use strict';

const fs = require('fs');
const path = require('path');

const MAX_SBOM_BYTES = 64 * 1024 * 1024;

class SbomError extends Error {}

function readJsonFile(p) {
  let st;
  try { st = fs.lstatSync(p); } catch (e) { throw new SbomError(`SBOM not found: ${p}`); }
  if (!st.isFile()) throw new SbomError(`${p} is not a regular file (symlinks are not followed)`);
  if (st.size > MAX_SBOM_BYTES) throw new SbomError(`${p} exceeds ${MAX_SBOM_BYTES} bytes`);
  const text = fs.readFileSync(p, 'utf8');
  try { return { data: JSON.parse(text), sha256: require('crypto').createHash('sha256').update(text).digest('hex') }; } catch (e) { throw new SbomError(`${p} is not valid JSON: ${e.message}`); }
}

function nameFromLockPath(key) {
  const i = key.lastIndexOf('node_modules/');
  return i >= 0 ? key.slice(i + 'node_modules/'.length) : key;
}

function fromLockfile(lock) {
  const out = [];
  const root = (lock.packages && lock.packages['']) || {};
  const directSpecs = { ...(root.optionalDependencies || {}), ...(root.devDependencies || {}), ...(root.dependencies || {}) };
  if (lock.packages && typeof lock.packages === 'object') {
    for (const [key, e] of Object.entries(lock.packages)) {
      if (key === '' || !e || typeof e !== 'object' || e.link === true) continue;
      if (!key.includes('node_modules/')) continue; // workspace package sources
      const name = e.name || nameFromLockPath(key);
      if (typeof e.version !== 'string') continue;
      out.push({ name, version: e.version, path: key, direct: key === `node_modules/${name}` && Object.prototype.hasOwnProperty.call(directSpecs, name), dev: e.dev === true, optional: e.optional === true });
    }
  } else if (lock.dependencies && typeof lock.dependencies === 'object') {
    const walk = (deps, prefix, depth) => {
      for (const [name, e] of Object.entries(deps || {})) {
        if (!e || typeof e.version !== 'string') continue;
        out.push({ name, version: e.version, path: `${prefix}${name}`, direct: depth === 0, dev: e.dev === true, optional: e.optional === true });
        if (e.dependencies) walk(e.dependencies, `${prefix}${name}/node_modules/`, depth + 1);
      }
    };
    walk(lock.dependencies, 'node_modules/', 0);
  } else {
    throw new SbomError('lockfile has no "packages"/"dependencies" structure');
  }
  return out;
}

function fromCycloneDx(bom) {
  const out = [];
  const visit = (components) => {
    for (const c of components || []) {
      if (!c || typeof c !== 'object') continue;
      const purl = typeof c.purl === 'string' ? c.purl : '';
      const m = /^pkg:npm\/((?:%40|@)[^/@]+\/)?([^@/?#]+)@([^?#]+)/.exec(purl);
      if (m) {
        const scope = m[1] ? decodeURIComponent(m[1]).replace(/\/$/, '') : null;
        out.push({ name: scope ? `${scope}/${decodeURIComponent(m[2])}` : decodeURIComponent(m[2]), version: decodeURIComponent(m[3]), path: c['bom-ref'] || purl, direct: null, dev: false, optional: false });
      }
      if (Array.isArray(c.components)) visit(c.components);
    }
  };
  visit(bom.components);
  return out;
}

/** @returns {{format, path, sha256, packages: Array<{name, version, path, direct, dev, optional}>}} */
function loadSbom(p) {
  const { data, sha256 } = readJsonFile(p);
  if (!data || typeof data !== 'object') throw new SbomError(`${p}: not a JSON object`);
  let format; let packages;
  if (data.bomFormat === 'CycloneDX') { format = `CycloneDX ${data.specVersion || '?'}`; packages = fromCycloneDx(data); }
  else if (data.packages || data.dependencies) { format = `npm lockfile v${data.lockfileVersion || 1}`; packages = fromLockfile(data); }
  else throw new SbomError(`${p}: neither a package-lock.json nor a CycloneDX JSON SBOM`);
  const seen = new Set();
  packages = packages.filter(x => { const k = `${x.path}@${x.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
  return { format, path: path.resolve(p), sha256, packages };
}

module.exports = { loadSbom, fromLockfile, fromCycloneDx, SbomError };
