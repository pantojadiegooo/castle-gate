'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { compare } = require('./inventory.cjs');

const pkg = (version, integrity) => ({ version, integrity, resolved: 'https://secret@invalid/' });
const lock = entries => ({ lockfileVersion: 3, packages: { '': {}, ...entries } });
const a = pkg('1.0.0', 'sha512-original');
const b = pkg('2.0.0', 'sha512-new');

test('inventory counts nested and scoped packages and detects same-version SRI drift', () => {
  const base = lock({ 'node_modules/a': a, 'node_modules/a/node_modules/@x/b': b, 'node_modules/c': b });
  const current = lock({ 'node_modules/c': pkg('2.0.0', 'sha512-changed'), 'node_modules/d': pkg('1.2.3'),
    'node_modules/a/node_modules/@x/b': a });
  const report = compare(base, current);
  assert.deepEqual(report.counts, { baseline: 3, current: 3, added: 1, removed: 1, changed: 2,
    integrityChanged: 2, sameVersionIntegrityChanged: 1, missingIntegrity: 1 });
  assert.deepEqual(report.changes.map(c => c.name), ['a', '@x/b', 'c', 'd']);
  assert.doesNotMatch(JSON.stringify(report), /secret|sha512|https:/);
  const reordered = lock(Object.fromEntries(Object.entries(current.packages).reverse()));
  assert.deepEqual(compare(base, reordered), report);
  assert.deepEqual(compare(base, base).changes, []);
});

test('inventory rejects malformed or unsupported lock data without echoing values', () => {
  for (const input of [null, {}, {lockfileVersion:1}, lock({'node_modules/x': null}),
    lock({'node_modules/@x/b':pkg('https://secret@host/')}),
    lock({'node_modules/evil\nsecret':a}), lock({'node_modules/x':pkg('1.0.0', {})})]) {
    assert.throws(() => compare(lock({}), input), e => !e.message.includes('secret'));
  }
});
