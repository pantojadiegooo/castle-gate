'use strict';
// A lockfile out of sync with package.json must never let the dependency audit PASS.
const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runDependencyAudit } = require('../castle-gate/cli/bin');

function site(pkg, lock) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-lock-sync-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg));
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify(lock));
  return dir;
}

describe('dependency audit — lockfile/manifest sync', () => {
  it('declared dependency missing from the lockfile => INCONCLUSIVE (never PASS)', async () => {
    const dir = site({ name: 's', version: '1.0.0', dependencies: { astro: '^5.0.0' } },
      { name: 's', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 's', version: '1.0.0' } } });
    const r = await runDependencyAudit(dir, { offline: true });
    assert.strictEqual(r.audit.status, 'INCONCLUSIVE');
    assert.match(r.audit.reason, /out of sync/);
    assert.match(r.audit.reason, /astro/);
  });

  it('manifest with no dependencies and an empty lockfile => PASS', async () => {
    const dir = site({ name: 's', version: '1.0.0' },
      { name: 's', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 's', version: '1.0.0' } } });
    const r = await runDependencyAudit(dir, { offline: true });
    assert.strictEqual(r.audit.status, 'PASS');
  });

  it('malformed package.json next to a lockfile => INCONCLUSIVE', async () => {
    const dir = site({}, { lockfileVersion: 3, packages: { '': {} } });
    fs.writeFileSync(path.join(dir, 'package.json'), '{ "dependencies": ');
    const r = await runDependencyAudit(dir, { offline: true });
    assert.strictEqual(r.audit.status, 'INCONCLUSIVE');
  });
});
