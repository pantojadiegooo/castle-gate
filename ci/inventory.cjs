'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');

const isObject = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const digest = value => createHash('sha256').update(value).digest('hex');
const packagePath = /^(?:node_modules\/(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+\/)*node_modules\/(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i;
const semver = /^\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?(?:\+[a-z0-9.-]+)?$/i;

// Registry packages only. Never emit raw lockfile fields, registry URLs or SRI strings.
function inventory(lock) {
  if (!isObject(lock) || ![2, 3].includes(lock.lockfileVersion) ||
      !isObject(lock.packages) || !isObject(lock.packages[''])) {
    throw new Error('Expected npm lockfile v2 or v3 with root package');
  }
  const entries = new Map();
  for (const [location, item] of Object.entries(lock.packages)) {
    if (location === '') continue;
    if (location.length > 2048 || !packagePath.test(location) || !isObject(item) ||
        item.link || typeof item.version !== 'string' || item.version.length > 128 ||
        !semver.test(item.version) || (item.integrity !== undefined &&
        (typeof item.integrity !== 'string' || !item.integrity.trim()))) {
      throw new Error('Invalid or unsupported npm package record');
    }
    const name = location.slice(location.lastIndexOf('node_modules/') + 13);
    entries.set(location, {
      name, version: item.version,
      integrityFingerprint: item.integrity === undefined ? null : digest(item.integrity)
    });
  }
  return entries;
}

function compare(baseline, current) {
  const before = inventory(baseline);
  const after = inventory(current);
  const counts = { baseline: before.size, current: after.size, added: 0, removed: 0,
    changed: 0, integrityChanged: 0, sameVersionIntegrityChanged: 0, missingIntegrity: 0 };
  const changes = [];
  for (const location of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const a = before.get(location);
    const b = after.get(location);
    if (b && b.integrityFingerprint === null) counts.missingIntegrity++;
    const integrityChanged = Boolean(a && b && a.integrityFingerprint !== b.integrityFingerprint);
    if (a && b && a.version === b.version && !integrityChanged) continue;
    const kind = !a ? 'added' : !b ? 'removed' : 'changed';
    counts[kind]++;
    if (integrityChanged) {
      counts.integrityChanged++;
      if (a.version === b.version) counts.sameVersionIntegrityChanged++;
    }
    changes.push({ kind, name: (a || b).name, locationId: digest(location),
      before: a?.version ?? null, after: b?.version ?? null, integrityChanged,
      beforeIntegrityFingerprint: a?.integrityFingerprint ?? null,
      afterIntegrityFingerprint: b?.integrityFingerprint ?? null });
  }
  return { schema: 1, counts, changes };
}

function main([base, current, output]) {
  const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
  const report = compare(read(base), read(current));
  fs.writeFileSync(output, JSON.stringify(report, null, 2) + '\n', { mode: 0o600 });
  const c = report.counts;
  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, [
      '### Inventario npm',
      '| Base | Actual | Altas | Bajas | Cambios | Integridad distinta | Misma versión e integridad distinta | Sin integridad |',
      '|---:|---:|---:|---:|---:|---:|---:|---:|',
      '| ' + Object.values(c).join(' | ') + ' |', '', ''
    ].join('\n'));
  }
}

module.exports = { compare };
if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch {
    console.error('Inventory comparison failed. Check lockfile formats and output paths.');
    process.exitCode = 1;
  }
}
