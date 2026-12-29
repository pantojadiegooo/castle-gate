/**
 * Castle Security & Quality Gate — Signed manual-review attestations
 *
 * Some required CQS controls cannot be decided soundly by an automated sensor (visible focus
 * indicators, non-text contrast, target size, platform-level rate limiting, ...). For those, an
 * authorized reviewer can sign a time-boxed attestation bound to exactly what was reviewed.
 *
 * Trust model (fail closed):
 *  - Attestations are read ONLY from an operator --attestations file (never discovered in the
 *    scanned repository) and require an operator --trust-ring (otherwise the CLI exits 3).
 *  - Ed25519 over RFC 8785 canonical JSON of the attestation without its `signature` member.
 *    The reviewer is identified by the trust-ring key that actually verifies; the claimed
 *    reviewer.key_id must equal that key's fingerprint (it is never trusted on its own).
 *  - The reviewer's role must cover the control (same role table as governed waivers) and the
 *    reviewer registration must be inside its validity window.
 *  - reviewed_at <= now (5 min skew), now < expires_at <= reviewed_at + max_validity_days (<= 90).
 *  - scope.target_name must equal the scanned project; a commit-scoped attestation must equal the
 *    scan --commit; a site-scoped one must match --site-url and the content digest of the
 *    rendered build that was scanned.
 *  - control_id must be on the manual-eligible allow-list (manual-attestation-policy.json).
 *  - An attestation never overrides a FAIL from an automated sensor; such cases are recorded as
 *    conflicts. A manual FAIL always applies (FAIL wins).
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { canonicalHash } = require('../crypto/canonicalizer');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');
const { parseStrictIsoTimestamp, MAX_CLOCK_SKEW_MS, DAY_MS } = require('../crypto/timestamps');
const { getRequiredRoleForControl, isRoleSufficient } = require('./approver-trust-ring');
const { readOperatorFile, isInside, parseHttpsUrl, rankOf, worstOf } = require('../evidence/ingestion/common');

const ATTESTATION_SCHEMA = 'castle-gate/manual-attestation/v1';
const SUMMARY_SCHEMA = 'castle-gate/manual-attestations/v1';
const SITE_DIGEST_SCHEMA = 'castle-gate/site-content-digest/v1';
const EVIDENCE_KIND = 'signed_manual_attestation';
const HARD_MAX_VALIDITY_DAYS = 90;
const MAX_ATTESTATIONS = 200;
const MAX_TEXT = 2000;
const DEFAULT_POLICY_PATH = path.join(__dirname, 'manual-attestation-policy.json');
const VALID_RESULTS = Object.freeze(['PASS', 'FAIL', 'N/A']);
const TOP_LEVEL_KEYS = new Set(['schema', 'attestation_id', 'control_id', 'result', 'na_reason', 'scope', 'method',
  'reviewed_at', 'expires_at', 'reviewer', 'signature']);
const COMMIT_SCOPE_KEYS = ['commit_sha', 'target_name'];
const SITE_SCOPE_KEYS = ['content_digest', 'site_url', 'target_name'];
const COMMIT_RE = /^[0-9a-f]{40}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CONTROL_RE = /^[A-Z]{2,4}-\d{2}\.\d{1,2}$/;

class AttestationInputError extends Error {
  constructor(message) {
    super(`--attestations: ${message}`);
    this.name = 'AttestationInputError';
  }
}

// ---------------------------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------------------------

/** Loads and validates the manual-eligible allow-list. Throws on anything malformed. */
function loadManualAttestationPolicy(policyPath = DEFAULT_POLICY_PATH) {
  const bytes = fs.readFileSync(policyPath);
  let data;
  try { data = JSON.parse(bytes.toString('utf8')); } catch (e) { throw new Error(`Invalid manual attestation policy ${policyPath}: ${e.message}`); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(`Manual attestation policy ${policyPath} must be a JSON object.`);
  if (!Array.isArray(data.eligible_controls) || !data.eligible_controls.every(c => typeof c === 'string' && CONTROL_RE.test(c))) {
    throw new Error(`Manual attestation policy ${policyPath}: eligible_controls must be an array of CQS control ids.`);
  }
  let maxDays = data.max_validity_days === undefined ? HARD_MAX_VALIDITY_DAYS : data.max_validity_days;
  if (!Number.isInteger(maxDays) || maxDays < 1 || maxDays > HARD_MAX_VALIDITY_DAYS) {
    throw new Error(`Manual attestation policy ${policyPath}: max_validity_days must be an integer in [1, ${HARD_MAX_VALIDITY_DAYS}].`);
  }
  return Object.freeze({
    path: policyPath,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    eligible_controls: Object.freeze(Array.from(new Set(data.eligible_controls))),
    max_validity_days: maxDays
  });
}

// ---------------------------------------------------------------------------------------------
// Rendered-site content digest (binds a site-scoped review to the exact build that was scanned)
// ---------------------------------------------------------------------------------------------

/**
 * Deterministic digest of a built site directory: sha256 over the RFC 8785 canonical list of
 * [relative path, sha256(file)] for every regular file. Symlinks and special files are refused.
 * @returns {string} "sha256:<hex>"
 */
function computeSiteContentDigest(root) {
  if (typeof root !== 'string' || !path.isAbsolute(root)) throw new Error('site directory must be an absolute path');
  const st = fs.lstatSync(root);
  if (!st.isDirectory()) throw new Error('site directory is not a real directory');
  const files = [];
  let total = 0;
  const walk = (dir, depth) => {
    if (depth > 32) throw new Error('site directory is too deep');
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { walk(full, depth + 1); continue; }
      if (!e.isFile()) throw new Error(`refusing non-regular file in site directory: ${path.relative(root, full)}`);
      if (files.length >= 50000) throw new Error('site directory holds too many files');
      const bytes = fs.readFileSync(full);
      total += bytes.length;
      if (total > 2 * 1024 * 1024 * 1024) throw new Error('site directory is too large');
      files.push([path.relative(root, full).split(path.sep).join('/'), crypto.createHash('sha256').update(bytes).digest('hex')]);
    }
  };
  walk(root, 0);
  if (files.length === 0) throw new Error('site directory is empty');
  files.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return 'sha256:' + canonicalHash({ schema: SITE_DIGEST_SCHEMA, files });
}

/** Canonical form of a site URL for comparison: https origin + path without trailing slash. */
function canonicalSiteUrl(value) {
  const u = parseHttpsUrl(value);
  if (!u || u.search || u.hash) return null;
  const p = u.pathname.replace(/\/+$/, '');
  return `https://${u.host.toLowerCase()}${p}`;
}

// ---------------------------------------------------------------------------------------------
// Creation (used by `castle-gate attest`)
// ---------------------------------------------------------------------------------------------

function oneLine(v, max) {
  return String(v).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').slice(0, max);
}

function isText(v, max = MAX_TEXT) {
  return typeof v === 'string' && v.trim().length > 0 && v.length <= max && !/[\0]/.test(v);
}

/**
 * Builds and signs a manual attestation.
 * @param {{controlId: string, result: 'PASS'|'FAIL'|'N/A', method: string, naReason?: string,
 *          project: string, commit?: string, siteUrl?: string, contentDigest?: string,
 *          expiresDays: number, privateKeyPem: string, now?: Date, policy?: Object}} p
 */
function createManualAttestation(p) {
  const policy = p.policy || loadManualAttestationPolicy();
  if (typeof p.controlId !== 'string' || !policy.eligible_controls.includes(p.controlId)) {
    throw new Error(`Control "${p.controlId}" is not eligible for manual attestation (eligible: ${policy.eligible_controls.join(', ')}).`);
  }
  if (!VALID_RESULTS.includes(p.result)) throw new Error(`result must be one of ${VALID_RESULTS.join(', ')}.`);
  if (!isText(p.method)) throw new Error(`method must be a non-empty description (<= ${MAX_TEXT} chars) of how the review was done.`);
  if (p.result === 'N/A' && !isText(p.naReason)) throw new Error('result N/A requires a non-empty na_reason.');
  if (p.result !== 'N/A' && p.naReason !== undefined && p.naReason !== null) throw new Error('na_reason is only allowed with result N/A.');
  if (!isText(p.project, 200)) throw new Error('project (scope.target_name) is required.');
  if (!Number.isInteger(p.expiresDays) || p.expiresDays < 1 || p.expiresDays > policy.max_validity_days) {
    throw new Error(`expires-days must be an integer in [1, ${policy.max_validity_days}].`);
  }
  let scope;
  if (p.commit) {
    if (p.siteUrl || p.contentDigest) throw new Error('scope is either a commit or a site URL + content digest, not both.');
    const sha = String(p.commit).toLowerCase();
    if (!COMMIT_RE.test(sha)) throw new Error('commit must be a full 40-hex commit SHA.');
    scope = { target_name: p.project, commit_sha: sha };
  } else {
    const site = canonicalSiteUrl(p.siteUrl);
    if (!site) throw new Error('scope requires --commit <40-hex sha> or --site-url <https url> with a content digest.');
    if (!DIGEST_RE.test(p.contentDigest || '')) throw new Error('content digest must be "sha256:<64 hex>".');
    scope = { target_name: p.project, site_url: site, content_digest: p.contentDigest };
  }
  const privObj = typeof p.privateKeyPem === 'string' ? crypto.createPrivateKey(p.privateKeyPem) : p.privateKeyPem;
  if (privObj.asymmetricKeyType !== 'ed25519') throw new Error('reviewer key must be an Ed25519 private key.');
  const keyId = deriveKeyId(crypto.createPublicKey(privObj));
  const now = p.now ? new Date(p.now) : new Date();
  const payload = {
    schema: ATTESTATION_SCHEMA,
    attestation_id: `ATT-${p.controlId.replace(/[^A-Za-z0-9]/g, '_')}-${crypto.randomBytes(8).toString('hex')}`,
    control_id: p.controlId,
    result: p.result,
    scope,
    method: p.method,
    reviewed_at: now.toISOString(),
    expires_at: new Date(now.getTime() + p.expiresDays * DAY_MS).toISOString(),
    reviewer: { key_id: keyId }
  };
  if (p.result === 'N/A') payload.na_reason = p.naReason;
  const sig = signPayload(payload, privObj);
  return { ...payload, signature: { algorithm: 'ed25519', signature_base64: sig.signature_base64 } };
}

// ---------------------------------------------------------------------------------------------
// Loading + validation
// ---------------------------------------------------------------------------------------------

/**
 * Reads the operator attestation file once (bytes + SHA-256). Throws AttestationInputError when the
 * file is missing, unreadable, not JSON, not an array or too large (CLI exit 3). Individual
 * attestations are validated later and rejected one by one.
 */
function loadManualAttestationsFile(filePath, { targetDir } = {}) {
  let file;
  try { file = readOperatorFile(filePath, '--attestations'); } catch (e) { throw new AttestationInputError(e.message.replace(/^--attestations: /, '')); }
  let text = file.bytes.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  let data;
  try { data = JSON.parse(text); } catch (e) { throw new AttestationInputError(`invalid JSON in ${filePath}: ${e.message}`); }
  if (!Array.isArray(data)) throw new AttestationInputError(`${filePath} must contain a JSON array of attestations.`);
  if (data.length === 0) throw new AttestationInputError(`${filePath} contains no attestations.`);
  if (data.length > MAX_ATTESTATIONS) throw new AttestationInputError(`${filePath} holds ${data.length} attestations (max ${MAX_ATTESTATIONS}).`);
  return {
    entries: data,
    binding: {
      flag: '--attestations',
      path: file.path,
      sha256: file.sha256,
      size_bytes: file.size_bytes,
      inside_scanned_target: isInside(targetDir, file.path),
      kind: ATTESTATION_SCHEMA,
      attestation_count: data.length
    }
  };
}

function isTrustRing(c) {
  return Boolean(c && typeof c === 'object' && typeof c.findApprover === 'function' && Array.isArray(c.approvers));
}

/**
 * Validates one attestation. Returns { valid: true, ... } or { valid: false, reason }.
 * @param {Object} att
 * @param {{trustRing, policy, projectName: string, commitSha?: string, siteUrl?: string,
 *          siteContentDigest?: Function|string|null, nowMs: number}} ctx
 */
function validateManualAttestation(att, ctx) {
  const reject = (reason) => ({ valid: false, reason });
  if (!att || typeof att !== 'object' || Array.isArray(att)) return reject('not a JSON object');
  for (const k of Object.keys(att)) if (!TOP_LEVEL_KEYS.has(k)) return reject(`unknown field "${k}"`);
  if (att.schema !== ATTESTATION_SCHEMA) return reject(`schema must be "${ATTESTATION_SCHEMA}"`);
  if (typeof att.attestation_id !== 'string' || !ID_RE.test(att.attestation_id)) return reject('invalid attestation_id');
  if (typeof att.control_id !== 'string' || !CONTROL_RE.test(att.control_id)) return reject('invalid control_id');
  if (!ctx.policy.eligible_controls.includes(att.control_id)) {
    return reject(`control ${att.control_id} is not eligible for manual attestation (policy allow-list)`);
  }
  if (!VALID_RESULTS.includes(att.result)) return reject(`result must be one of ${VALID_RESULTS.join(', ')}`);
  if (att.result === 'N/A') {
    if (!isText(att.na_reason)) return reject('result N/A requires a non-empty na_reason');
  } else if (att.na_reason !== undefined) {
    return reject('na_reason is only allowed with result N/A');
  }
  if (!isText(att.method)) return reject('method must be a non-empty description of the review');

  // Signature first: nothing below is trusted until an authorized key verifies it.
  if (!isTrustRing(ctx.trustRing)) return reject('no Approver Trust Ring configured (fail-closed)');
  const sig = att.signature;
  if (!sig || typeof sig !== 'object' || Array.isArray(sig) || sig.algorithm !== 'ed25519' || typeof sig.signature_base64 !== 'string' ||
      Object.keys(sig).some(k => k !== 'algorithm' && k !== 'signature_base64')) {
    return reject('missing or malformed ed25519 signature');
  }
  const { signature, ...payload } = att;
  let approver = null;
  for (const a of ctx.trustRing.approvers) {
    if (!a || !a.public_key_pem) continue;
    if (verifySignature(payload, sig.signature_base64, a.public_key_pem).valid) { approver = a; break; }
  }
  if (!approver) return reject('signature does not verify against any reviewer key in the Approver Trust Ring');
  let verifiedKeyId;
  try { verifiedKeyId = deriveKeyId(approver.public_key_pem); } catch (e) { return reject('trust ring key cannot be fingerprinted'); }
  if (!att.reviewer || typeof att.reviewer !== 'object' || Array.isArray(att.reviewer) ||
      Object.keys(att.reviewer).some(k => k !== 'key_id') || att.reviewer.key_id !== verifiedKeyId) {
    return reject(`reviewer.key_id does not match the verifying key ${verifiedKeyId}`);
  }

  // Time window.
  const nowMs = ctx.nowMs;
  const reviewedMs = parseStrictIsoTimestamp(att.reviewed_at);
  const expiresMs = parseStrictIsoTimestamp(att.expires_at);
  if (reviewedMs === null) return reject('reviewed_at is not a strict ISO-8601 timestamp');
  if (expiresMs === null) return reject('expires_at is not a strict ISO-8601 timestamp');
  if (reviewedMs - nowMs > MAX_CLOCK_SKEW_MS) return reject(`reviewed_at (${att.reviewed_at}) is in the future`);
  if (expiresMs <= reviewedMs) return reject('expires_at is not after reviewed_at');
  if (expiresMs - reviewedMs > ctx.policy.max_validity_days * DAY_MS) {
    return reject(`validity exceeds the maximum of ${ctx.policy.max_validity_days} days`);
  }
  if (nowMs >= expiresMs) return reject(`expired on ${att.expires_at}`);

  // Reviewer registration + role.
  const validFromMs = parseStrictIsoTimestamp(approver.validity && approver.validity.valid_from);
  const validUntilMs = parseStrictIsoTimestamp(approver.validity && approver.validity.valid_until);
  if (validFromMs === null || validUntilMs === null) return reject('reviewer registration has an invalid validity window');
  if (nowMs < validFromMs || reviewedMs < validFromMs) return reject(`reviewer registration is not active until ${approver.validity.valid_from}`);
  if (nowMs >= validUntilMs || reviewedMs >= validUntilMs) return reject(`reviewer registration expired on ${approver.validity.valid_until}`);
  const requiredRole = getRequiredRoleForControl(att.control_id);
  if (!isRoleSufficient(approver.identity && approver.identity.role, requiredRole)) {
    return reject(`reviewer role "${approver.identity && approver.identity.role}" is insufficient for ${att.control_id} (requires "${requiredRole}")`);
  }

  // Scope binding.
  const scope = att.scope;
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) return reject('missing scope');
  const keys = Object.keys(scope).sort();
  if (!isText(scope.target_name, 200) || scope.target_name !== ctx.projectName) {
    return reject(`scope.target_name "${scope.target_name}" does not match the scanned project "${ctx.projectName}"`);
  }
  let scopeKind;
  if (keys.join(',') === COMMIT_SCOPE_KEYS.join(',')) {
    scopeKind = 'commit';
    if (typeof scope.commit_sha !== 'string' || !COMMIT_RE.test(scope.commit_sha)) return reject('scope.commit_sha must be a full 40-hex lowercase SHA');
    if (!ctx.commitSha) return reject('commit-scoped attestation but the scan has no --commit');
    if (scope.commit_sha !== String(ctx.commitSha).toLowerCase()) {
      return reject(`scope.commit_sha ${scope.commit_sha} does not match the scanned commit ${ctx.commitSha}`);
    }
  } else if (keys.join(',') === SITE_SCOPE_KEYS.join(',')) {
    scopeKind = 'site';
    const want = canonicalSiteUrl(scope.site_url);
    if (!want || want !== scope.site_url) return reject('scope.site_url must be a canonical https URL (no query, fragment or trailing slash)');
    const have = ctx.siteUrl ? canonicalSiteUrl(ctx.siteUrl) : null;
    if (!have) return reject('site-scoped attestation but the scan has no valid --site-url');
    if (have !== want) return reject(`scope.site_url ${want} does not match --site-url ${have}`);
    if (typeof scope.content_digest !== 'string' || !DIGEST_RE.test(scope.content_digest)) return reject('scope.content_digest must be "sha256:<64 hex>"');
    let actual = null;
    try { actual = typeof ctx.siteContentDigest === 'function' ? ctx.siteContentDigest() : ctx.siteContentDigest; } catch (e) { actual = null; }
    if (!actual) return reject('site-scoped attestation but no rendered build (CASTLE_RENDERED_DIR) is available to verify content_digest');
    if (actual !== scope.content_digest) return reject(`scope.content_digest does not match the scanned build (${actual})`);
  } else {
    return reject('scope must be {target_name, commit_sha} or {target_name, site_url, content_digest}');
  }

  return {
    valid: true,
    control_id: att.control_id,
    result: att.result,
    scope_kind: scopeKind,
    reviewer_key_id: verifiedKeyId,
    reviewer_identity: { name: approver.identity.name, role: approver.identity.role },
    attestation_sha256: canonicalHash(att)
  };
}

/**
 * Validates every attestation and merges the honored ones into scanResult.raw_evidence.
 * Mutates scanResult; returns the summary written to gate_evidence.manual_attestations.
 */
function applyManualAttestations(scanResult, loaded, ctx) {
  if (!scanResult.raw_evidence || typeof scanResult.raw_evidence !== 'object') scanResult.raw_evidence = {};
  if (!scanResult.gate_evidence || typeof scanResult.gate_evidence !== 'object') scanResult.gate_evidence = {};
  const raw = scanResult.raw_evidence;
  const ge = scanResult.gate_evidence;
  const nowMs = typeof ctx.nowMs === 'number' ? ctx.nowMs : Date.now();
  const policy = ctx.policy || loadManualAttestationPolicy();
  let digestCache;
  const vctx = {
    ...ctx,
    nowMs,
    policy,
    siteContentDigest: () => {
      if (digestCache === undefined) {
        try { digestCache = ctx.renderedDir ? computeSiteContentDigest(ctx.renderedDir) : null; } catch (e) { digestCache = null; }
      }
      return digestCache;
    }
  };

  const honored = [];
  const rejected = [];
  const conflicts = [];
  const seenIds = new Set();
  const byControl = new Map();

  for (const att of loaded.entries) {
    // Untrusted until verified: only short single-line strings are echoed into evidence and logs.
    const label = (v) => (typeof v === 'string' ? oneLine(v, 128) : null);
    const id = att && typeof att === 'object' ? label(att.attestation_id) : null;
    const cid = att && typeof att === 'object' ? label(att.control_id) : null;
    const v = validateManualAttestation(att, vctx);
    if (!v.valid) { rejected.push({ attestation_id: id, control_id: cid, reason: oneLine(v.reason, 300) }); continue; }
    if (seenIds.has(id)) { rejected.push({ attestation_id: id, control_id: cid, reason: 'duplicate attestation_id' }); continue; }
    seenIds.add(id);
    const record = {
      attestation_id: id,
      control_id: cid,
      result: att.result,
      evidence_kind: EVIDENCE_KIND,
      reviewer_key_id: v.reviewer_key_id,
      reviewer: v.reviewer_identity,
      method: att.method,
      scope: att.scope,
      scope_kind: v.scope_kind,
      reviewed_at: att.reviewed_at,
      expires_at: att.expires_at,
      attestation_sha256: v.attestation_sha256,
      ...(att.result === 'N/A' ? { na_reason: att.na_reason } : {})
    };
    if (!byControl.has(cid)) byControl.set(cid, []);
    byControl.get(cid).push(record);
  }

  for (const [cid, records] of byControl) {
    // Several attestations for one control: the worst result decides (FAIL > PASS > N/A).
    const order = { 'N/A': 1, PASS: 2, FAIL: 3 };
    const worst = records.reduce((w, r) => (order[r.result] > order[w.result] ? r : w), records[0]);
    if (new Set(records.map(r => r.result)).size > 1) {
      conflicts.push({ control_id: cid, kind: 'attestations_disagree', results: records.map(r => ({ attestation_id: r.attestation_id, result: r.result })), applied: worst.result });
    }
    const manual = {
      status: worst.result,
      type: 'manual',
      evidence_kind: EVIDENCE_KIND,
      details: `Signed manual attestation ${worst.attestation_id} by ${worst.reviewer_key_id} (${worst.reviewer.role}): ${worst.method}`,
      reviewer_key_id: worst.reviewer_key_id,
      method: worst.method,
      attestation_id: worst.attestation_id,
      attestation_sha256: worst.attestation_sha256,
      reviewed_at: worst.reviewed_at,
      expires_at: worst.expires_at,
      manual_attestations: records.map(r => ({ attestation_id: r.attestation_id, result: r.result, reviewer_key_id: r.reviewer_key_id, attestation_sha256: r.attestation_sha256 })),
      findings: [],
      ...(worst.result === 'N/A' ? { not_applicable: true, na_reason: worst.na_reason } : {})
    };
    const current = raw[cid];
    const currentRank = rankOf(current);
    if (current && currentRank === 4 && worst.result !== 'FAIL') {
      // An automated FAIL is never overridden by a manual PASS / N/A.
      conflicts.push({ control_id: cid, kind: 'sensor_fail_not_overridden', sensor_status: 'FAIL', attestation_result: worst.result,
        attestation_ids: records.map(r => r.attestation_id) });
      raw[cid] = { ...current, manual_attestation_conflict: manual.manual_attestations };
      for (const r of records) honored.push({ ...r, applied: false, reason: 'automated sensor FAIL stands' });
      continue;
    }
    if (!current || currentRank === 3 || currentRank === 0) {
      raw[cid] = manual; // fills an UNEXECUTED / missing control
    } else {
      // Sensor PASS / N/A: worst-of. A manual FAIL overrides; otherwise the sensor verdict stays and
      // the attestation is kept as supporting evidence.
      const merged = worstOf(current, manual);
      raw[cid] = merged === manual ? manual : { ...current, supporting_manual_attestations: manual.manual_attestations };
    }
    for (const r of records) honored.push({ ...r, applied: true });
  }

  const summary = {
    schema: SUMMARY_SCHEMA,
    evaluated_at: new Date(nowMs).toISOString(),
    policy_sha256: policy.sha256,
    eligible_controls: policy.eligible_controls.slice(),
    max_validity_days: policy.max_validity_days,
    file: { path: loaded.binding.path, sha256: loaded.binding.sha256, size_bytes: loaded.binding.size_bytes },
    honored,
    rejected,
    conflicts
  };
  ge.manual_attestations = summary;
  const reports = Array.isArray(ge.ingested_reports) ? ge.ingested_reports : [];
  ge.ingested_reports = reports.concat([{ ...loaded.binding }]);
  return summary;
}

module.exports = {
  ATTESTATION_SCHEMA,
  EVIDENCE_KIND,
  HARD_MAX_VALIDITY_DAYS,
  DEFAULT_POLICY_PATH,
  AttestationInputError,
  loadManualAttestationPolicy,
  computeSiteContentDigest,
  canonicalSiteUrl,
  createManualAttestation,
  loadManualAttestationsFile,
  validateManualAttestation,
  applyManualAttestations
};
