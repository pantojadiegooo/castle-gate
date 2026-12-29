/**
 * Castle Security & Quality Gate — Strict CrUX (Chrome UX Report API) ingestion.
 *
 * Input: the JSON body of a `records:queryRecord` response saved by the operator and passed
 * with --crux <file>. Maps the p75 of real-user field data to the field controls:
 *   PER-01.2  largest_contentful_paint  p75 <= 2500 ms
 *   PER-02.2  interaction_to_next_paint p75 <= 200 ms
 *   PER-03.2  cumulative_layout_shift   p75 <= 0.1
 *
 * - An API error body with status NOT_FOUND (HTTP 404) means CrUX has no data for the origin:
 *   that is the registry's N/A condition ("insufficient real-user traffic in CrUX"), which is
 *   legitimate for small sites. A metric missing from an otherwise valid record is N/A for the
 *   same reason. Field N/A never becomes FAIL, and lab data never substitutes field data.
 * - Any other API error body => UNEXECUTED (the query did not produce evidence).
 * - The record key (origin or url) must be https and on the --site-url host, else exit 3. With the
 *   operator-only --crux-origin <origin> (the production origin while --site-url is a preview
 *   deployment of the commit), the record key must be an ORIGIN record exactly equal to it.
 * - CrUX is a 28-day rolling window published with a lag; the record is stale when its
 *   collectionPeriod.lastDate is older than max-age + CRUX_PUBLICATION_LAG_HOURS => UNEXECUTED.
 * - No file given => the field controls are UNEXECUTED (never PASS).
 */

'use strict';

const { IngestionError, FUTURE_SKEW_MS, parseJsonObject, parseHttpsUrl, unexecuted } = require('./common');

const FLAG = '--crux';
const CRUX_CONTROLS = Object.freeze(['PER-01.2', 'PER-02.2', 'PER-03.2']);
const CRUX_PUBLICATION_LAG_HOURS = 96;
const INSUFFICIENT_REASON = 'insufficient real-user traffic in CrUX';

const FIELD_METRICS = Object.freeze([
  { id: 'PER-01.2', metric: 'largest_contentful_paint', threshold: 2500, unit: 'ms', label: 'LCP p75 (field)' },
  { id: 'PER-02.2', metric: 'interaction_to_next_paint', threshold: 200, unit: 'ms', label: 'INP p75 (field)' },
  { id: 'PER-03.2', metric: 'cumulative_layout_shift', threshold: 0.1, unit: '', label: 'CLS p75 (field)' }
]);

function fieldNa(label, why) {
  return {
    status: 'N/A',
    not_applicable: true,
    has_sufficient_telemetry: false,
    is_field_telemetry: true,
    source_tool: 'Chrome UX Report',
    evidence_type: 'field_telemetry',
    na_reason: INSUFFICIENT_REASON,
    details: `${label}: N/A — ${INSUFFICIENT_REASON}${why ? ` (${why})` : ''}.`
  };
}

function dateOf(d) {
  if (!d || typeof d !== 'object') return NaN;
  const { year, month, day } = d;
  if (![year, month, day].every(n => Number.isInteger(n))) return NaN;
  if (month < 1 || month > 12 || day < 1 || day > 31) return NaN;
  return Date.UTC(year, month - 1, day, 23, 59, 59);
}

/**
 * Validates and maps one CrUX response file.
 * @param {{path, bytes, sha256}} file
 * @param {{siteHost: string, nowMs: number, maxAgeMs: number, maxAgeHours: number}} opts
 * @returns {{controls, meta, findings}}
 */
function ingestCrux(file, opts) {
  const body = parseJsonObject(file, FLAG);
  const where = file.path;
  const controls = {};
  const findings = [];

  if (body.error !== undefined) {
    const e = body.error;
    if (!e || typeof e !== 'object' || (typeof e.code !== 'number' && typeof e.status !== 'string')) {
      throw new IngestionError(`${where}: malformed CrUX error body.`, FLAG);
    }
    if (e.status === 'NOT_FOUND' || e.code === 404) {
      for (const m of FIELD_METRICS) controls[m.id] = fieldNa(m.label, 'CrUX API returned NOT_FOUND for the origin');
      return { controls, findings, meta: { outcome: 'NOT_FOUND', key: null, form_factor: null, collection_period: null } };
    }
    const why = `CrUX API error ${e.code || ''} ${e.status || ''}`.trim();
    for (const m of FIELD_METRICS) controls[m.id] = unexecuted(`${m.label}: ${why}; the query produced no field evidence.`, { source_tool: 'Chrome UX Report' });
    return { controls, findings, meta: { outcome: 'API_ERROR', error: why, key: null } };
  }

  const record = body.record;
  if (!record || typeof record !== 'object' || Array.isArray(record)) throw new IngestionError(`${where}: no "record" (not a CrUX queryRecord response).`, FLAG);
  const key = record.key;
  if (!key || typeof key !== 'object') throw new IngestionError(`${where}: record.key missing.`, FLAG);
  const keyUrl = key.origin !== undefined ? key.origin : key.url;
  const u = parseHttpsUrl(keyUrl);
  if (!u) throw new IngestionError(`${where}: record.key origin/url must be https (got "${keyUrl}").`, FLAG);
  if (opts.cruxOrigin) {
    if (key.origin === undefined || u.origin.toLowerCase() !== opts.cruxOrigin || String(key.origin).replace(/\/$/, '').toLowerCase() !== opts.cruxOrigin) {
      throw new IngestionError(`${where}: CrUX record key "${keyUrl}" is not the --crux-origin "${opts.cruxOrigin}" origin record.`, FLAG);
    }
  } else if (u.host.toLowerCase() !== opts.siteHost) {
    throw new IngestionError(`${where}: CrUX record is for host "${u.host}", not --site-url host "${opts.siteHost}".`, FLAG);
  }
  if (key.formFactor !== undefined && !['PHONE', 'DESKTOP', 'TABLET'].includes(key.formFactor)) {
    throw new IngestionError(`${where}: unknown record.key.formFactor "${key.formFactor}".`, FLAG);
  }
  const metrics = record.metrics;
  if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) throw new IngestionError(`${where}: record.metrics missing.`, FLAG);
  const cp = record.collectionPeriod;
  const lastMs = cp ? dateOf(cp.lastDate) : NaN;
  const firstMs = cp ? dateOf(cp.firstDate) : NaN;
  if (!Number.isFinite(lastMs) || !Number.isFinite(firstMs) || firstMs > lastMs) {
    throw new IngestionError(`${where}: record.collectionPeriod firstDate/lastDate missing or invalid.`, FLAG);
  }
  if (lastMs - opts.nowMs > 24 * 36e5 + FUTURE_SKEW_MS) throw new IngestionError(`${where}: collectionPeriod.lastDate is in the future.`, FLAG);

  const meta = {
    outcome: 'RECORD',
    key: { [key.origin !== undefined ? 'origin' : 'url']: u.href, form_factor: key.formFactor || 'ALL' },
    collection_period: {
      first_date: new Date(firstMs).toISOString().slice(0, 10),
      last_date: new Date(lastMs).toISOString().slice(0, 10)
    }
  };

  const staleLimitMs = opts.maxAgeMs + CRUX_PUBLICATION_LAG_HOURS * 36e5;
  if (opts.nowMs - lastMs > staleLimitMs) {
    meta.stale = true;
    for (const m of FIELD_METRICS) {
      controls[m.id] = unexecuted(`${m.label}: CrUX collection period ended ${meta.collection_period.last_date}, older than ${opts.maxAgeHours}h + ${CRUX_PUBLICATION_LAG_HOURS}h publication lag (stale).`, { source_tool: 'Chrome UX Report', stale: true });
    }
    return { controls, findings, meta };
  }

  for (const m of FIELD_METRICS) {
    const entry = metrics[m.metric];
    if (entry === undefined) {
      controls[m.id] = fieldNa(m.label, `CrUX has no ${m.metric} data for this ${meta.key.origin ? 'origin' : 'URL'}`);
      continue;
    }
    const p75raw = entry && entry.percentiles && entry.percentiles.p75;
    const p75 = typeof p75raw === 'string' && /^\d+(\.\d+)?$/.test(p75raw) ? Number(p75raw) : p75raw;
    if (typeof p75 !== 'number' || !Number.isFinite(p75) || p75 < 0) {
      throw new IngestionError(`${where}: metrics.${m.metric}.percentiles.p75 is not a number.`, FLAG);
    }
    const pass = p75 <= m.threshold;
    controls[m.id] = {
      status: pass ? 'PASS' : 'FAIL',
      is_field_telemetry: true,
      has_sufficient_telemetry: true,
      source_tool: 'Chrome UX Report',
      evidence_type: 'field_telemetry',
      numeric_value: p75,
      threshold: m.threshold,
      details: `${m.label}: ${p75}${m.unit} vs Core Web Vitals "good" <= ${m.threshold}${m.unit} (${meta.key.form_factor}, ${meta.collection_period.first_date}..${meta.collection_period.last_date}).`
    };
    if (!pass) {
      findings.push({
        rule_id: `CRUX_${m.metric.toUpperCase()}_P75`,
        source_tool: 'Chrome UX Report',
        severity: 'MEDIUM',
        cqs_control_id: m.id,
        file: u.href,
        line: 1,
        column: 1,
        message: `${m.label} ${p75}${m.unit} exceeds ${m.threshold}${m.unit}`,
        details: { p75, threshold: m.threshold }
      });
    }
  }
  return { controls, findings, meta };
}

module.exports = {
  CRUX_CONTROLS,
  CRUX_PUBLICATION_LAG_HOURS,
  INSUFFICIENT_REASON,
  ingestCrux
};
