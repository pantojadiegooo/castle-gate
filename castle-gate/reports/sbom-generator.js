/**
 * Castle Security & Quality Gate — SBOM Generator (CycloneDX v1.5 & SPDX v2.3)
 * 
 * Generates standards-compliant Software Bill of Materials (SBOM) artifacts
 * in CycloneDX v1.5 JSON and SPDX v2.3 formats, binding them cryptographically into evaluation evidence.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const { parseSpdxExpression, normalizeLicenseField } = require('../analyzers/license-compliance-probe');

const SBOM_ENGINE_VERSION = '2.0.0';
const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
const SRI_ALGS = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };

/** Percent-encodes one purl path segment (purl spec: '@' of an npm scope becomes %40). */
function purlSegment(s) {
  return encodeURIComponent(String(s)).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

/**
 * Package URL for an npm package: pkg:npm/%40scope/name@version (version omitted when unknown).
 * @param {string} name e.g. "@babel/parser"
 * @param {string|null} version
 * @param {Object} [qualifiers]
 */
function npmPurl(name, version, qualifiers) {
  const n = String(name);
  let ns = '';
  let base = n;
  if (n.startsWith('@') && n.includes('/')) {
    ns = purlSegment(n.slice(0, n.indexOf('/'))) + '/';
    base = n.slice(n.indexOf('/') + 1);
  }
  let purl = `pkg:npm/${ns}${purlSegment(base)}`;
  if (version) purl += `@${purlSegment(version)}`;
  const q = qualifiers ? Object.keys(qualifiers).filter(k => qualifiers[k]).sort() : [];
  if (q.length > 0) purl += '?' + q.map(k => `${k}=${purlSegment(qualifiers[k])}`).join('&');
  return purl;
}

/** Converts an SRI string ("sha512-<base64> sha1-<base64>") to CycloneDX hashes (hex). */
function sriToHashes(integrity) {
  if (typeof integrity !== 'string') return [];
  const out = [];
  for (const part of integrity.trim().split(/\s+/)) {
    const m = /^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/=]+)(\?.*)?$/.exec(part);
    if (!m) continue;
    const hex = Buffer.from(m[2], 'base64').toString('hex');
    const expectedLen = { sha1: 40, sha256: 64, sha384: 96, sha512: 128 }[m[1]];
    if (hex.length !== expectedLen) continue;
    if (!out.some(h => h.alg === SRI_ALGS[m[1]])) out.push({ alg: SRI_ALGS[m[1]], content: hex });
  }
  return out;
}

/** CycloneDX `licenses` array for a license string (SPDX expression when it parses). */
function cdxLicenses(licenseString) {
  if (!licenseString) return undefined;
  try {
    const tree = parseSpdxExpression(licenseString);
    if (tree.type === 'license' && !tree.plus && !tree.exception) return [{ license: { id: tree.id } }];
    return [{ expression: licenseString }];
  } catch (e) {
    return [{ license: { name: String(licenseString).slice(0, 200) } }];
  }
}

function isExactVersion(spec) {
  return /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/.test(String(spec).trim());
}

/** Directory that contains a node_modules entry path ("a/node_modules/b" -> "a"). */
function parentOf(pkgPath) {
  const idx = pkgPath.lastIndexOf('/node_modules/');
  if (idx === -1) return '';
  return pkgPath.slice(0, idx);
}

/** npm's resolution: nearest node_modules/<dep> walking up from the requiring package. */
function resolveDependencyPath(fromPath, depName, known) {
  let base = fromPath;
  for (let guard = 0; guard < 256; guard++) {
    const candidate = base === '' ? `node_modules/${depName}` : `${base}/node_modules/${depName}`;
    if (known.has(candidate)) return candidate;
    if (base === '') return null;
    base = parentOf(base);
    if (!base.includes('node_modules/')) {
      // Workspace roots ("packages/a") fall back to the hoisted root node_modules.
      const rootCandidate = `node_modules/${depName}`;
      return known.has(rootCandidate) ? rootCandidate : null;
    }
  }
  return null;
}

function readJsonFile(file, maxBytes) {
  const st = fs.statSync(file);
  if (!st.isFile() || st.size > maxBytes) throw new Error(`${path.basename(file)} is too large or not a regular file`);
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/**
 * Builds the dependency inventory of an npm project from its lockfile (v1/v2/v3), falling back
 * to package.json ranges only when no lockfile exists. Nothing is executed.
 *
 * @param {string} targetDir
 * @returns {{ source: string, lockfileVersion: number|null, root: Object, components: Array<Object>, rootDeps: string[] }}
 */
function buildNpmInventory(targetDir) {
  const pkgJsonPath = path.join(targetDir, 'package.json');
  const shrinkwrap = path.join(targetDir, 'npm-shrinkwrap.json');
  const lockfilePath = fs.existsSync(shrinkwrap) ? shrinkwrap : path.join(targetDir, 'package-lock.json');
  const inv = { source: 'none', lockfileVersion: null, root: { name: null, version: null, license: null }, components: [], rootDeps: [] };

  let pkgData = null;
  if (fs.existsSync(pkgJsonPath)) {
    try { pkgData = readJsonFile(pkgJsonPath, 8 * 1024 * 1024); } catch (e) { pkgData = null; }
  }
  if (pkgData && typeof pkgData === 'object') {
    inv.root = { name: typeof pkgData.name === 'string' ? pkgData.name : null, version: typeof pkgData.version === 'string' ? pkgData.version : null, license: normalizeLicenseField(pkgData.license, pkgData.licenses) };
  }

  let lockData = null;
  if (fs.existsSync(lockfilePath)) {
    try { lockData = readJsonFile(lockfilePath, MAX_LOCKFILE_BYTES); } catch (e) { lockData = null; }
  }

  const byKey = new Map(); // name@version -> component
  const pathToKey = new Map();
  const edgesByPath = new Map();

  const addComponent = (entryPath, name, info, flags) => {
    const version = typeof info.version === 'string' ? info.version : null;
    const key = `${name}@${version}`;
    pathToKey.set(entryPath, key);
    const resolved = typeof info.resolved === 'string' ? info.resolved : null;
    let comp = byKey.get(key);
    if (!comp) {
      const qualifiers = {};
      if (resolved && /^git\+|^git:|^github:/.test(resolved)) qualifiers.vcs_url = resolved;
      comp = {
        name, version,
        purl: npmPurl(name, version, qualifiers),
        integrity: typeof info.integrity === 'string' ? info.integrity : null,
        resolved,
        license: normalizeLicenseField(info.license, info.licenses),
        paths: [],
        production: false,
        optional: true,
        hasInstallScript: info.hasInstallScript === true
      };
      byKey.set(key, comp);
    }
    comp.paths.push(entryPath);
    if (!flags.dev) comp.production = true;
    if (!flags.optional) comp.optional = false;
    if (!comp.integrity && typeof info.integrity === 'string') comp.integrity = info.integrity;
    if (!comp.license) comp.license = normalizeLicenseField(info.license, info.licenses);
  };

  if (lockData && lockData.packages && typeof lockData.packages === 'object') {
    inv.source = 'lockfile';
    inv.lockfileVersion = typeof lockData.lockfileVersion === 'number' ? lockData.lockfileVersion : null;
    const rootEntry = lockData.packages[''] || {};
    inv.rootDeps = [].concat(Object.keys(rootEntry.dependencies || {}), Object.keys(rootEntry.devDependencies || {}),
      Object.keys(rootEntry.optionalDependencies || {}), Object.keys(rootEntry.peerDependencies || {}));
    if (!inv.root.license && rootEntry.license) inv.root.license = normalizeLicenseField(rootEntry.license);
    for (const [p, info] of Object.entries(lockData.packages)) {
      if (p === '' || !info || typeof info !== 'object' || info.link === true) continue;
      if (!p.includes('node_modules/')) continue;
      const name = typeof info.name === 'string' ? info.name : p.slice(p.lastIndexOf('node_modules/') + 'node_modules/'.length);
      if (typeof info.version !== 'string') continue;
      addComponent(p, name, info, { dev: info.dev === true, optional: info.optional === true || info.devOptional === true });
      edgesByPath.set(p, [].concat(Object.keys(info.dependencies || {}), Object.keys(info.optionalDependencies || {}), Object.keys(info.peerDependencies || {})));
    }
  } else if (lockData && lockData.dependencies && typeof lockData.dependencies === 'object') {
    inv.source = 'lockfile';
    inv.lockfileVersion = typeof lockData.lockfileVersion === 'number' ? lockData.lockfileVersion : 1;
    inv.rootDeps = Object.keys(lockData.dependencies);
    const walk = (deps, prefix, depth) => {
      if (depth > 64) return;
      for (const [name, info] of Object.entries(deps)) {
        if (!info || typeof info !== 'object' || typeof info.version !== 'string') continue;
        const p = `${prefix}node_modules/${name}`;
        addComponent(p, name, info, { dev: info.dev === true, optional: info.optional === true });
        edgesByPath.set(p, Object.keys(info.requires || {}));
        if (info.dependencies && typeof info.dependencies === 'object') walk(info.dependencies, `${p}/`, depth + 1);
      }
    };
    walk(lockData.dependencies, '', 0);
  } else if (pkgData) {
    inv.source = 'manifest';
    const sections = [['dependencies', false], ['optionalDependencies', false], ['devDependencies', true]];
    for (const [section, dev] of sections) {
      for (const [depName, spec] of Object.entries(pkgData[section] || {})) {
        const exact = isExactVersion(spec) ? String(spec).trim() : null;
        const key = `${depName}@${exact}`;
        if (byKey.has(key)) continue;
        byKey.set(key, {
          name: depName, version: exact, version_range: exact ? null : String(spec), purl: npmPurl(depName, exact),
          integrity: null, resolved: null, license: null, paths: [], production: !dev, optional: section === 'optionalDependencies', hasInstallScript: false
        });
        inv.rootDeps.push(depName);
      }
    }
  }

  // Dependency graph (lockfile only): package path -> resolved child component keys.
  const known = new Set(pathToKey.keys());
  const depsByKey = new Map();
  for (const [p, names] of edgesByPath) {
    const fromKey = pathToKey.get(p);
    const set = depsByKey.get(fromKey) || new Set();
    for (const d of names) {
      const target = resolveDependencyPath(p, d, known);
      if (target) set.add(pathToKey.get(target));
    }
    depsByKey.set(fromKey, set);
  }
  const rootKeys = new Set();
  for (const d of inv.rootDeps) {
    const target = known.has(`node_modules/${d}`) ? `node_modules/${d}` : null;
    if (target) rootKeys.add(pathToKey.get(target));
    else {
      for (const [k, c] of byKey) if (c.name === d && inv.source === 'manifest') rootKeys.add(k);
    }
  }

  inv.components = Array.from(byKey.entries()).map(([key, c]) => ({ key, ...c, dependsOn: Array.from(depsByKey.get(key) || []) }));
  inv.rootDependsOn = Array.from(rootKeys);
  inv.components.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : String(a.version).localeCompare(String(b.version))));
  return inv;
}

/**
 * Extracts dependency tree components (kept for the SPDX generator and older callers).
 *
 * @param {string} targetDir
 * @returns {Array<Object>} List of components
 */
function extractDependencies(targetDir) {
  const inv = buildNpmInventory(targetDir);
  return inv.components.map(c => ({
    name: c.name,
    version: c.version || c.version_range || 'UNRESOLVED',
    purl: c.purl,
    integrity: c.integrity,
    license: c.license,
    scope: c.production ? (c.optional ? 'optional' : 'required') : 'excluded'
  }));
}

/**
 * Generates a CycloneDX v1.5 JSON SBOM document from the npm lockfile: purl (with %40 scope),
 * integrity hashes converted from SRI to hex, declared licenses, distribution URLs, scope
 * (required / optional / excluded for dev-only) and the full dependency graph.
 * Deterministic for a given input (fixed timestamp/serial unless provided).
 *
 * @param {string} targetDir
 * @param {Object} [metadata] { projectName, projectVersion, timestamp, serialNumber, commitSha, vulnerabilities }
 * @returns {Object} CycloneDX 1.5 SBOM JSON
 */
function generateCycloneDxSbom(targetDir, metadata = {}) {
  const inv = buildNpmInventory(targetDir);
  const projectName = metadata.projectName || inv.root.name || path.basename(path.resolve(targetDir));
  const projectVersion = metadata.projectVersion || inv.root.version || '1.0.0';
  const timestamp = metadata.timestamp || '2026-08-18T00:00:00.000Z';

  let serialUuid = metadata.serialNumber;
  if (!serialUuid) {
    if (metadata.commitSha) {
      const hash = crypto.createHash('sha256').update(metadata.commitSha).digest('hex');
      serialUuid = `urn:uuid:${hash.substring(0, 8)}-${hash.substring(8, 12)}-4${hash.substring(13, 16)}-a${hash.substring(17, 20)}-${hash.substring(20, 32)}`;
    } else {
      serialUuid = 'urn:uuid:00000000-0000-4000-a000-000000000000';
    }
  }

  const refByKey = new Map(inv.components.map(c => [c.key, c.purl]));
  const rootRef = inv.root.name ? npmPurl(inv.root.name, inv.root.version) : `castle:root:${projectName}`;

  const cycloneDxComponents = inv.components.map(c => {
    const compObj = {
      'bom-ref': c.purl,
      type: 'library',
      name: c.name.startsWith('@') && c.name.includes('/') ? c.name.slice(c.name.indexOf('/') + 1) : c.name,
      version: c.version || '',
      scope: c.production ? (c.optional ? 'optional' : 'required') : 'excluded',
      purl: c.purl
    };
    if (c.name.startsWith('@') && c.name.includes('/')) compObj.group = c.name.slice(0, c.name.indexOf('/'));
    const hashes = sriToHashes(c.integrity);
    if (hashes.length > 0) compObj.hashes = hashes;
    const licenses = cdxLicenses(c.license);
    if (licenses) compObj.licenses = licenses;
    if (c.resolved && /^https:\/\//i.test(c.resolved)) compObj.externalReferences = [{ type: 'distribution', url: c.resolved }];
    const props = [];
    if (!c.production) props.push({ name: 'cdx:npm:package:development', value: 'true' });
    if (c.hasInstallScript) props.push({ name: 'castle:npm:hasInstallScript', value: 'true' });
    if (c.version_range) props.push({ name: 'castle:npm:versionRange', value: c.version_range });
    for (const p of c.paths.slice(0, 20)) props.push({ name: 'cdx:npm:package:path', value: p });
    if (props.length > 0) compObj.properties = props;
    return compObj;
  });

  const dependencies = [{ ref: rootRef, dependsOn: inv.rootDependsOn.map(k => refByKey.get(k)).filter(Boolean).sort() }];
  for (const c of inv.components) {
    dependencies.push({ ref: c.purl, dependsOn: Array.from(new Set(c.dependsOn.map(k => refByKey.get(k)).filter(Boolean))).sort() });
  }

  const rootComponent = { 'bom-ref': rootRef, type: 'application', name: projectName, version: projectVersion };
  if (inv.root.name) rootComponent.purl = rootRef;
  const rootLicenses = cdxLicenses(inv.root.license);
  if (rootLicenses) rootComponent.licenses = rootLicenses;

  const sbomDoc = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: serialUuid.startsWith('urn:uuid:') ? serialUuid : `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: timestamp,
      lifecycles: [{ phase: inv.source === 'lockfile' ? 'build' : 'design' }],
      tools: {
        components: [
          { type: 'application', group: 'Grupo Castillo', name: 'Castle Gate SBOM Engine', version: SBOM_ENGINE_VERSION }
        ]
      },
      component: rootComponent,
      properties: [
        { name: 'castle:sbom:source', value: inv.source },
        { name: 'castle:sbom:lockfileVersion', value: inv.lockfileVersion === null ? 'none' : String(inv.lockfileVersion) }
      ]
    },
    components: cycloneDxComponents,
    dependencies
  };
  if (Array.isArray(metadata.vulnerabilities) && metadata.vulnerabilities.length > 0) {
    sbomDoc.vulnerabilities = metadata.vulnerabilities.map(v => {
      const vulnObj = {
        'bom-ref': `vuln-${v.id || 'unknown'}`,
        id: v.id || 'UNKNOWN',
        source: { name: v.id && v.id.startsWith('CVE-') ? 'NVD' : 'OSV' }
      };
      if (v.cvss) {
        vulnObj.ratings = [
          {
            source: { name: 'NVD' },
            score: typeof v.cvss.base_score === 'number' ? v.cvss.base_score : undefined,
            severity: v.severity ? v.severity.toLowerCase() : 'medium',
            method: 'CVSSv31',
            vector: v.cvss.vector || undefined
          }
        ];
      }
      vulnObj.properties = [];
      if (v.epss) {
        vulnObj.properties.push(
          { name: 'castle:epss:score', value: String(v.epss.score) },
          { name: 'castle:epss:percentile', value: String(v.epss.percentile) }
        );
      }
      if (v.cisa_kev) {
        vulnObj.properties.push(
          { name: 'castle:cisa_kev:in_kev', value: String(v.cisa_kev.in_kev) }
        );
      }
      if (v.risk_priority) {
        vulnObj.properties.push(
          { name: 'castle:risk_priority:score', value: String(v.risk_priority.score) },
          { name: 'castle:risk_priority:category', value: String(v.risk_priority.category) }
        );
      }
      if (v.package) {
        vulnObj.affects = [
          { ref: npmPurl(v.package, v.version || null) }
        ];
      }
      return vulnObj;
    });
  }

  return sbomDoc;
}

/**
 * Generates an SPDX v2.3 JSON SBOM document.
 * 
 * @param {string} targetDir 
 * @param {Object} [metadata]
 * @returns {Object} SPDX 2.3 SBOM JSON
 */
function generateSpdxSbom(targetDir, metadata = {}) {
  const components = extractDependencies(targetDir);
  const projectName = metadata.projectName || path.basename(path.resolve(targetDir));
  const projectVersion = metadata.projectVersion || '1.0.0';
  const timestamp = metadata.timestamp || '2026-08-18T00:00:00.000Z';
  const docNamespace = metadata.docNamespace || `https://grupocastillo.com/spdxdocs/${projectName}-canonical`;

  const spdxPackages = [
    {
      name: projectName,
      SPDXID: 'SPDXRef-Package-Root',
      versionInfo: projectVersion,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      supplier: 'Organization: Grupo Castillo'
    },
    ...components.map((c, idx) => ({
      name: c.name,
      SPDXID: `SPDXRef-Package-${idx + 1}-${c.name.replace(/[^a-zA-Z0-9]/g, '_')}`,
      versionInfo: c.version,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      externalRefs: [
        {
          referenceCategory: 'PACKAGE-MANAGER',
          referenceType: 'purl',
          referenceLocator: c.purl
        }
      ]
    }))
  ];

  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `${projectName}-SBOM`,
    documentNamespace: docNamespace,
    creationInfo: {
      creators: ['Tool: Castle Gate Assurance Engine 1.0.0', 'Organization: Grupo Castillo'],
      created: timestamp
    },
    packages: spdxPackages
  };
}

/**
 * Exports SBOM to JSON file.
 * 
 * @param {Object} sbomJson 
 * @param {string} outputDir 
 * @param {string} [fileName='sbom-cyclonedx.json'] 
 * @returns {string} File path
 */
function exportSbomToFile(sbomJson, outputDir, fileName = 'sbom-cyclonedx.json') {
  if (!fs.existsSync(outputDir)) {
    fs.mkdirSync(outputDir, { recursive: true });
  }
  const targetPath = path.join(outputDir, fileName);
  fs.writeFileSync(targetPath, JSON.stringify(sbomJson, null, 2), 'utf8');
  return targetPath;
}

module.exports = {
  buildNpmInventory,
  npmPurl,
  sriToHashes,
  generateCycloneDxSbom,
  generateSpdxSbom,
  exportSbomToFile
};
