/**
 * Castle Gate — --crux-origin: CrUX field data for the PRODUCTION origin while --site-url is the
 * commit's preview deployment. The record key must be exactly that origin; staleness unchanged.
 */
'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { loadOperatorReports, applyIngestedEvidence, IngestionError } = require('../castle-gate/evidence/ingestion');
const { runCli } = require('../castle-gate/cli/bin');

const PREVIEW = 'https://servicios-castillo-git-abc.vercel.app/';
const ORIGIN = 'https://grupocastillo.lat';
let WORK;
const write = (name, data) => { const p = path.join(WORK, name); fs.writeFileSync(p, JSON.stringify(data)); return p; };
const day = (d) => ({ year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate() });
function record(origin, lastDaysAgo = 2) {
  const last = new Date(Date.now() - lastDaysAgo * 86400000);
  const first = new Date(last.getTime() - 27 * 86400000);
  return { record: { key: { origin, formFactor: 'PHONE' }, metrics: {
    largest_contentful_paint: { percentiles: { p75: 1900 } }, interaction_to_next_paint: { percentiles: { p75: 120 } }, cumulative_layout_shift: { percentiles: { p75: '0.03' } }
  }, collectionPeriod: { firstDate: day(first), lastDate: day(last) } } };
}

before(() => { WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-crux-origin-')); });
after(() => fs.rmSync(WORK, { recursive: true, force: true }));

describe('--crux-origin', () => {
  it('accepts the production origin record while --site-url is a preview deployment', () => {
    const loaded = loadOperatorReports({ crux: write('ok.json', record(ORIGIN)), cruxOrigin: ORIGIN, siteUrl: PREVIEW });
    assert.equal(loaded.crux.meta.outcome, 'RECORD');
    assert.equal(loaded.bindings[0].crux_origin, ORIGIN);
    const scan = { raw_evidence: {}, gate_evidence: {}, detailed_findings: {} };
    applyIngestedEvidence(scan, loaded, { gateLevel: 'C4' });
    for (const id of ['PER-01.2', 'PER-02.2', 'PER-03.2']) assert.equal(scan.raw_evidence[id].status, 'PASS', id);
  });

  it('without --crux-origin the production record is still rejected for a preview --site-url', () => {
    assert.throws(() => loadOperatorReports({ crux: write('ok2.json', record(ORIGIN)), siteUrl: PREVIEW }), IngestionError);
  });

  it('the record key must equal the --crux-origin exactly (origin record, same host, no other origin)', () => {
    for (const [name, key] of [['www', 'https://www.grupocastillo.lat'], ['other', 'https://evil.example'], ['http', 'http://grupocastillo.lat']]) {
      assert.throws(() => loadOperatorReports({ crux: write(`k-${name}.json`, record(key)), cruxOrigin: ORIGIN, siteUrl: PREVIEW }), IngestionError, name);
    }
    const urlRecord = record(ORIGIN);
    urlRecord.record.key = { url: ORIGIN + '/', formFactor: 'PHONE' };
    assert.throws(() => loadOperatorReports({ crux: write('url-key.json', urlRecord), cruxOrigin: ORIGIN, siteUrl: PREVIEW }), /--crux-origin/);
  });

  it('--crux-origin must be a canonical https origin and requires --crux', () => {
    const file = write('ok3.json', record(ORIGIN));
    for (const bad of ['http://grupocastillo.lat', 'https://grupocastillo.lat/path', 'https://grupocastillo.lat/?q=1', 'https://user:pw@grupocastillo.lat', 'https://GRUPOCASTILLO.lat#x', 'grupocastillo.lat']) {
      assert.throws(() => loadOperatorReports({ crux: file, cruxOrigin: bad, siteUrl: PREVIEW }), /--crux-origin/, bad);
    }
    assert.throws(() => loadOperatorReports({ cruxOrigin: ORIGIN, siteUrl: PREVIEW }), /requires --crux/);
  });

  it('staleness rules are unchanged and NOT_FOUND stays an evidence-backed N/A', () => {
    const stale = loadOperatorReports({ crux: write('stale.json', record(ORIGIN, 30)), cruxOrigin: ORIGIN, siteUrl: PREVIEW });
    assert.equal(stale.crux.meta.stale, true);
    assert.equal(stale.crux.controls['PER-01.2'].status, 'UNEXECUTED');
    const nf = loadOperatorReports({ crux: write('nf.json', { error: { code: 404, status: 'NOT_FOUND', message: 'x' } }), cruxOrigin: ORIGIN, siteUrl: PREVIEW });
    assert.equal(nf.crux.controls['PER-02.2'].status, 'N/A');
  });

  it('the CLI rejects --crux-origin outside scan and without --crux (exit 3)', async () => {
    const e = console.error, l = console.log; console.error = () => {}; console.log = () => {};
    try {
      assert.equal(await runCli(['verify', '--crux-origin', ORIGIN]), 3);
      assert.equal(await runCli(['scan', '--dir', WORK, '--level', 'C1', '--offline', '--site-url', PREVIEW, '--crux-origin', ORIGIN, '--output-dir', path.join(WORK, 'out')]), 3);
    } finally { console.error = e; console.log = l; }
  });
});
