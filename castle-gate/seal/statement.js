/**
 * Castle Gate Seal — Seal Statements ("Protegido por Castle Gate").
 *
 * A seal statement is a short-lived (<= 48 h), Ed25519-signed (DSSE over RFC 8785) document by
 * which the Castle Gate seal authority states, for ONE exact https origin, whether that site is
 * currently PROTECTED, needs ATTENTION, or is SUSPENDED. The status is never chosen by a human:
 * it is derived from verified inputs only —
 *   - the site's last passing release certificate (verified with the operator's gate key), and
 *   - the monitor's latest signed state for that origin (verified with the operator's monitor key).
 * Anything that cannot be verified makes the status SUSPENDED. Every statement is appended to the
 * public transparency log before it is returned, with a per-origin monotonic sequence.
 *
 * Statement (schema castle-gate/seal-statement/v1, see schemas/seal-statement.schema.json):
 * { "_type", "site": {"origin","host"}, "status", "reasons": [codes],
 *   "gate": {"level","decision","certificate_id","certificate_digest","commit","certificate_expires_at"} | null,
 *   "monitoring": {"observation_hash","observed_at","open_alerts": {critical,high,medium,low}} | null,
 *   "issued_at", "expires_at", "sequence",
 *   "authority": {"name","key_id","verification_url"},
 *   "transparency": {"log_id","index","previous_entry_hash"} }
 */

'use strict';

const { verifyAssuranceArtifact } = require('../verifier/castle-verify');
const { verifyMonitorState } = require('./monitor-state');
const { signEnvelope, verifyEnvelope } = require('./envelope');
const tlog = require('./transparency-log');
const {
  SEAL_PAYLOAD_TYPE, SEAL_STATEMENT_TYPE, SEAL_STATUSES, GATE_LEVEL_RE, MAX_SEAL_VALIDITY_HOURS,
  MAX_CLOCK_SKEW_MS, HOUR_MS, SealError, normalizeOrigin, originFileName, isoTime, parseTime,
  resolveNowMs, keyIdOf, loadPublicKeyPem, isPlainObject
} = require('./common');

const AUTHORITY_NAME = 'Castle Gate Seal Authority';
const DEFAULT_VALIDITY_HOURS = 24;
const DEFAULT_MAX_OBSERVATION_AGE_HOURS = 24;
const TLS_ATTENTION_DAYS = 14;
const CERT_ATTENTION_DAYS = 7;
const DAY_MS = 24 * HOUR_MS;

/** Reason codes. SUSPEND reasons force SUSPENDED; ATTENTION reasons downgrade PROTECTED. */
const REASONS = Object.freeze({
  CERT_INVALID: { level: 'SUSPEND', es: 'No hay un certificado de lanzamiento aprobado y vigente que se pueda verificar.' },
  MONITOR_INVALID: { level: 'SUSPEND', es: 'El estado del monitoreo no se pudo verificar (falta la firma o fue alterado).' },
  MONITOR_SITE_MISMATCH: { level: 'SUSPEND', es: 'El monitoreo corresponde a otro sitio.' },
  OBSERVATION_STALE: { level: 'SUSPEND', es: 'La última revisión del sitio es demasiado antigua.' },
  OBSERVATION_FUTURE: { level: 'SUSPEND', es: 'La fecha de la última revisión no es válida.' },
  GATE_NOT_PASSED: { level: 'SUSPEND', es: 'La última evaluación de Castle Gate no fue aprobada.' },
  GATE_DECISION_MISSING: { level: 'SUSPEND', es: 'No hay registro de la última evaluación de Castle Gate.' },
  GATE_COMMIT_MISMATCH: { level: 'SUSPEND', es: 'El certificado no corresponde a la última versión evaluada.' },
  OPEN_CRITICAL_ALERT: { level: 'SUSPEND', es: 'Hay una alerta crítica abierta.' },
  TLS_EXPIRED: { level: 'SUSPEND', es: 'El certificado HTTPS del sitio está vencido.' },
  OPEN_HIGH_ALERT: { level: 'ATTENTION', es: 'Hay una alerta importante en revisión.' },
  SITE_DOWN: { level: 'ATTENTION', es: 'El sitio no respondió en la última revisión.' },
  TLS_EXPIRING: { level: 'ATTENTION', es: `El certificado HTTPS vence en menos de ${TLS_ATTENTION_DAYS} días.` },
  CERT_EXPIRING: { level: 'ATTENTION', es: `La aprobación del último lanzamiento vence en menos de ${CERT_ATTENTION_DAYS} días.` }
});

function reasonText(code) {
  return (REASONS[code] && REASONS[code].es) || code;
}

/**
 * Derives the seal status from already-authenticated inputs. Pure function (tested directly).
 * @param {Object} p { origin, nowMs, certificate (verified payload|null), monitor (verified state|null),
 *                     monitorErrors?, maxObservationAgeHours }
 * @returns {{ status: string, reasons: string[], gate: Object|null, monitoring: Object|null }}
 */
function evaluateEligibility(p) {
  const reasons = new Set();
  const nowMs = p.nowMs;
  const cert = p.certificate || null;
  const mon = p.monitor || null;
  const maxObsAgeMs = (p.maxObservationAgeHours || DEFAULT_MAX_OBSERVATION_AGE_HOURS) * HOUR_MS;

  let gate = null;
  if (!cert) {
    reasons.add('CERT_INVALID');
  } else {
    const level = cert.governance && cert.governance.gate_level;
    const commit = cert.target_system && cert.target_system.commit_sha;
    const project = cert.target_system && cert.target_system.name;
    if (!GATE_LEVEL_RE.test(String(level)) || !/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(String(commit)) ||
        (p.expectedProject && project !== p.expectedProject)) {
      reasons.add('CERT_INVALID');
    } else {
      gate = {
        level,
        decision: 'PASSED',
        certificate_id: String(cert.certificate_id || ''),
        certificate_digest: cert.integrity_digest,
        commit,
        certificate_expires_at: cert.expires_at || null
      };
      const exp = parseTime(cert.expires_at);
      if (exp !== null && exp - nowMs < CERT_ATTENTION_DAYS * DAY_MS) reasons.add('CERT_EXPIRING');
    }
  }

  let monitoring = null;
  if (!mon) {
    reasons.add('MONITOR_INVALID');
  } else if (normalizeOrigin(mon.site) !== p.origin) {
    reasons.add('MONITOR_SITE_MISMATCH');
  } else {
    const obs = mon.latest_observation;
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const a of mon.open_alerts) counts[a.severity] += 1;
    monitoring = { observation_hash: obs.hash, observed_at: obs.observed_at, open_alerts: counts };
    const obsMs = parseTime(obs.observed_at);
    if (obsMs - nowMs > MAX_CLOCK_SKEW_MS) reasons.add('OBSERVATION_FUTURE');
    else if (nowMs - obsMs > maxObsAgeMs) reasons.add('OBSERVATION_STALE');
    if (counts.critical > 0) reasons.add('OPEN_CRITICAL_ALERT');
    if (counts.high > 0) reasons.add('OPEN_HIGH_ALERT');
    if (obs.availability && obs.availability.up === false) reasons.add('SITE_DOWN');
    if (obs.tls && obs.tls.valid_to) {
      const tlsLeft = parseTime(obs.tls.valid_to) - nowMs;
      if (tlsLeft <= 0) reasons.add('TLS_EXPIRED');
      else if (tlsLeft < TLS_ATTENTION_DAYS * DAY_MS) reasons.add('TLS_EXPIRING');
    }
    const gd = mon.latest_gate_decision;
    if (!gd) reasons.add('GATE_DECISION_MISSING');
    else {
      if (gd.gate_state !== 'PASSED') reasons.add('GATE_NOT_PASSED');
      // The certificate must be the one for the release the monitor saw evaluated for THIS site.
      if (gate && gd.commit !== gate.commit) reasons.add('GATE_COMMIT_MISMATCH');
    }
  }

  const list = [...reasons].sort();
  let status = 'PROTECTED';
  if (list.some(c => REASONS[c].level === 'SUSPEND')) status = 'SUSPENDED';
  else if (list.length > 0) status = 'ATTENTION';
  // Only verified facts are published; a SUSPENDED statement keeps them for transparency.
  return { status, reasons: list, gate, monitoring };
}

/** Verifies the release certificate with the operator's gate key. Returns the payload or null. */
function verifyCertificate(params, nowMs) {
  if (!params.certificatePath) return { payload: null, errors: ['No release certificate supplied.'] };
  const res = verifyAssuranceArtifact({
    artifactPath: params.certificatePath,
    artifactType: 'release-certificate',
    publicKeyPem: params.gatePublicKeyPem,
    trustAnchorPath: params.gateTrustAnchorPath,
    revocationManifestPath: params.revocationsPath,
    revocationAuthorityKeyPath: params.revocationKeyPath,
    now: nowMs
  });
  if (res.status !== 'VALID') return { payload: null, errors: res.details || ['Certificate invalid.'] };
  // castle-verify authenticated the file; re-read it to expose the signed payload fields.
  const raw = JSON.parse(require('fs').readFileSync(params.certificatePath, 'utf8'));
  const { integrity, ...payload } = raw;
  payload.integrity_digest = integrity.certificate_digest;
  return { payload, errors: [] };
}

/**
 * Issues a seal statement and logs it. Never accepts a requested status: status is derived.
 * @returns {{ envelope, statement, statement_sha256, status, reasons, diagnostics, entry }}
 */
function issueSealStatement(params) {
  const origin = normalizeOrigin(params.site);
  const nowMs = resolveNowMs(params.now);
  if (nowMs === null) throw new SealError('Invalid clock.', 'BAD_CLOCK');
  const validityHours = params.validityHours === undefined || params.validityHours === null ? DEFAULT_VALIDITY_HOURS : Number(params.validityHours);
  if (!Number.isFinite(validityHours) || validityHours <= 0 || validityHours > MAX_SEAL_VALIDITY_HOURS) {
    throw new SealError(`Seal validity must be in (0, ${MAX_SEAL_VALIDITY_HOURS}] hours.`, 'BAD_VALIDITY');
  }
  if (!params.authorityPrivateKeyPem) throw new SealError('Seal authority private key is required.', 'BAD_KEY');
  if (!params.logPath) throw new SealError('A transparency log path is required: every statement is logged.', 'NO_LOG');
  const authorityPub = loadPublicKeyPem(params.authorityPrivateKeyPem);
  const keyId = keyIdOf(authorityPub);
  const diagnostics = [];

  const certRes = verifyCertificate(params, nowMs);
  if (certRes.errors.length) diagnostics.push(...certRes.errors.map(e => `certificate: ${e}`));

  let monitor = null;
  if (params.monitorState === undefined || params.monitorState === null) {
    diagnostics.push('monitor: no monitor state supplied.');
  } else {
    const mres = verifyMonitorState(params.monitorState, params.monitorPublicKeyPem);
    if (mres.valid) monitor = mres.state;
    else diagnostics.push(...mres.errors.map(e => `monitor: ${e}`));
  }

  const elig = evaluateEligibility({
    origin, nowMs, certificate: certRes.payload, monitor, expectedProject: params.project || null,
    maxObservationAgeHours: params.maxObservationAgeHours
  });

  // Expiry never outlives the certificate nor the freshness window of the observation.
  let expiresMs = nowMs + validityHours * HOUR_MS;
  if (elig.status !== 'SUSPENDED') {
    const certExp = elig.gate && parseTime(elig.gate.certificate_expires_at);
    if (certExp) expiresMs = Math.min(expiresMs, certExp);
    const obsMs = elig.monitoring && parseTime(elig.monitoring.observed_at);
    if (obsMs) expiresMs = Math.min(expiresMs, obsMs + (params.maxObservationAgeHours || DEFAULT_MAX_OBSERVATION_AGE_HOURS) * HOUR_MS);
  }
  if (expiresMs <= nowMs) throw new SealError('Computed seal expiry is not in the future.', 'BAD_VALIDITY');

  const base = params.authorityBaseUrl ? normalizeOrigin(params.authorityBaseUrl) : null;

  return tlog.withLogLock(params.logPath, () => {
    const logState = tlog.loadLog(params.logPath, authorityPub, { allowMissing: true });
    if (!logState.ok) throw new SealError(`Refusing to issue: transparency log failed verification: ${logState.errors.join(' ')}`, 'LOG_INVALID');
    const sequence = tlog.nextSequence(logState.entries, origin);
    const index = logState.entries.length;
    const prevHash = index ? logState.entries[index - 1].entry_hash : tlog.GENESIS_HASH;

    const statement = {
      _type: SEAL_STATEMENT_TYPE,
      site: { origin, host: new URL(origin).host },
      status: elig.status,
      reasons: elig.reasons,
      gate: elig.gate,
      monitoring: elig.monitoring,
      issued_at: isoTime(nowMs),
      expires_at: isoTime(expiresMs),
      sequence,
      authority: {
        name: AUTHORITY_NAME,
        key_id: keyId,
        verification_url: base ? `${base}/v/${originFileName(origin)}.html` : null
      },
      transparency: { log_id: logState.log_id, index, previous_entry_hash: prevHash }
    };
    const envelope = signEnvelope(statement, params.authorityPrivateKeyPem, SEAL_PAYLOAD_TYPE);
    // Self-check before publishing anything.
    const check = verifyEnvelope(envelope, authorityPub, SEAL_PAYLOAD_TYPE);
    if (!check.valid) throw new SealError(`Self-verification failed: ${check.error}`, 'SELF_CHECK');

    const entry = tlog.buildEntry(logState.entries, logState.log_id, {
      origin, sequence, status: statement.status, statement_sha256: check.payload_sha256,
      issued_at: statement.issued_at, expires_at: statement.expires_at
    }, statement.issued_at);
    tlog.appendEntry(params.logPath, entry, logState.entries, params.authorityPrivateKeyPem, statement.issued_at);

    return {
      envelope, statement, statement_sha256: check.payload_sha256,
      status: statement.status, reasons: statement.reasons, diagnostics, entry
    };
  });
}

/** Structural checks on an authenticated statement. @returns {string[]} errors */
function validateStatement(st, nowMs, authorityKeyId) {
  const errors = [];
  if (st._type !== SEAL_STATEMENT_TYPE) errors.push('Not a Castle Gate seal statement.');
  if (!isPlainObject(st.site)) errors.push('Missing site.');
  if (!SEAL_STATUSES.includes(st.status)) errors.push(`Unknown status "${st.status}".`);
  if (!Array.isArray(st.reasons) || st.reasons.some(r => !Object.prototype.hasOwnProperty.call(REASONS, r))) errors.push('Unknown reason codes.');
  if (!Number.isInteger(st.sequence) || st.sequence < 1) errors.push('Bad sequence.');
  if (!isPlainObject(st.authority) || st.authority.key_id !== authorityKeyId) errors.push('Statement names another authority key.');
  const iss = parseTime(st.issued_at);
  const exp = parseTime(st.expires_at);
  if (iss === null || exp === null) errors.push('Bad issued_at / expires_at.');
  else {
    if (iss - nowMs > MAX_CLOCK_SKEW_MS) errors.push('Statement issued in the future.');
    if (exp <= nowMs) errors.push(`Statement expired at ${st.expires_at}.`);
    if (exp <= iss || exp - iss > MAX_SEAL_VALIDITY_HOURS * HOUR_MS) errors.push(`Statement validity exceeds ${MAX_SEAL_VALIDITY_HOURS} h.`);
  }
  if (st.status === 'PROTECTED') {
    if (!isPlainObject(st.gate) || !GATE_LEVEL_RE.test(String(st.gate.level)) || st.gate.decision !== 'PASSED') errors.push('PROTECTED without a passing gate.');
    if (!isPlainObject(st.monitoring)) errors.push('PROTECTED without monitoring.');
    if (st.reasons.length) errors.push('PROTECTED with open reasons.');
  }
  return errors;
}

/**
 * Offline verification of a seal statement envelope.
 * @param {Object} envelope
 * @param {Object} opts { authorityPublicKeyPem, site (expected origin), now, logPath?, logHeadPath? }
 * @returns {{ valid, effective_status, status, errors, statement, statement_sha256, inclusion }}
 *   effective_status is "NOT_VERIFIED" unless every check passed; only then is it the signed status.
 */
function verifySealStatement(envelope, opts = {}) {
  const out = { valid: false, effective_status: 'NOT_VERIFIED', status: null, errors: [], statement: null, statement_sha256: null, inclusion: null };
  const nowMs = resolveNowMs(opts.now);
  if (nowMs === null) { out.errors.push('Invalid clock.'); return out; }
  let expected;
  try { expected = normalizeOrigin(opts.site); } catch (e) { out.errors.push(`Expected site: ${e.message}`); return out; }
  let pub;
  try { pub = loadPublicKeyPem(opts.authorityPublicKeyPem); } catch (e) { out.errors.push(`Authority key: ${e.message}`); return out; }

  const res = verifyEnvelope(envelope, pub, SEAL_PAYLOAD_TYPE);
  if (!res.valid) { out.errors.push(res.error); return out; }
  const st = res.document;
  out.statement = st;
  out.statement_sha256 = res.payload_sha256;
  out.status = st.status;
  out.errors.push(...validateStatement(st, nowMs, res.key_id));
  if (isPlainObject(st.site) && st.site.origin !== expected) {
    out.errors.push(`Seal is bound to ${st.site.origin}, not ${expected} (copied seal).`);
  }
  if (opts.logPath) {
    const logState = tlog.loadLog(opts.logPath, pub, { headPath: opts.logHeadPath });
    const inc = tlog.checkInclusion(logState, st, res.payload_sha256);
    out.inclusion = inc;
    if (!inc.included) out.errors.push(...inc.errors.map(e => `log: ${e}`));
  }
  if (out.errors.length === 0) {
    out.valid = true;
    out.effective_status = st.status;
  }
  return out;
}

module.exports = {
  AUTHORITY_NAME,
  REASONS,
  DEFAULT_VALIDITY_HOURS,
  reasonText,
  evaluateEligibility,
  issueSealStatement,
  verifySealStatement,
  validateStatement
};
