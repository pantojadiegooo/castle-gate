/**
 * Castle Hunter — learning loop ("lessons"), TIGHTEN-ONLY.
 *
 * 1. After every run, each confirmed finding type (severity LOW and above) becomes a PROPOSED lesson:
 *    a signed, hash-chained entry in the `hunter-lessons` stream of the state dir (same format as the
 *    monitor history, verified with `hunter verify-log`). A lesson carries one machine-checkable
 *    expectation (e.g. "every route sends a valid HSTS header", "/.env must never be public").
 *    Duplicates (same expectation) are not re-proposed.
 * 2. Nothing becomes policy automatically. The operator reviews the proposals
 *    (`castle-gate hunter lessons --state-dir D --pubkey P`) and exports ONLY the lesson ids they
 *    approve into a signed policy-expectations document
 *    (`hunter lessons --approve <id>... --key <operator key> --trust-ring R --out expectations.json`).
 * 3. Consumers (the fix verifier here, and the gate when wired in) load that document with
 *    loadExpectations(), which verifies the operator signature against the trust ring and accepts
 *    only expectation kinds that ADD requirements. There is no kind that removes or relaxes a
 *    requirement, and mergeTightenOnly() can only grow the set, so a lesson can never loosen policy.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const history = require('../monitor/history');
const { canonicalHash } = require('../crypto/canonicalizer');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');
const { isRoleSufficient } = require('../policy/approver-trust-ring');
const { validateCsp, validateHsts, validateNosniff, validateReferrerPolicy, validatePermissionsPolicy, validateXfo, validateFrameAncestors, parseCsp, isVercelCatchAll } = require('../analyzers/deploy-config-probe');

const LESSONS_STREAM = 'hunter-lessons';
const EXPECTATIONS_SCHEMA = 'castle-gate/hunter-policy-expectations/v1';
const REQUIRED_ROLE = 'SECURITY_OFFICER';

const HEADER_VALIDATORS = Object.freeze({
  'strict-transport-security': validateHsts,
  'x-content-type-options': validateNosniff,
  'referrer-policy': validateReferrerPolicy,
  'permissions-policy': validatePermissionsPolicy,
  'content-security-policy': validateCsp
});

/** Allowed expectation kinds and their exact fields. Every one of them only ADDS a requirement. */
const KINDS = Object.freeze({
  'require-header': ['header'],
  'require-frame-protection': [],
  'require-security-txt': [],
  'require-cookie-flags': ['flags'],
  'require-output-encoding': ['parameter'],
  'forbid-public-path': ['path'],
  'forbid-public-source-maps': [],
  'forbid-directory-listing': [],
  'forbid-open-redirect': ['parameter'],
  'forbid-cors-origin-reflection-with-credentials': [],
  'forbid-mixed-content': [],
  'forbid-stack-traces': [],
  'forbid-library-below': ['library', 'version'],
  'forbid-http-method': ['method'],
  'forbid-host-header-reflection': [],
  'forbid-dangling-cname': ['name']
});

/** finding -> expectation (null when the finding teaches nothing checkable, e.g. INFO). */
function expectationFor(f) {
  if (!f || f.severity === 'INFO') return null;
  const hdr = { 'missing-hsts': 'strict-transport-security', 'missing-nosniff': 'x-content-type-options', 'missing-referrer-policy': 'referrer-policy', 'missing-permissions-policy': 'permissions-policy', 'missing-csp': 'content-security-policy', 'weak-csp': 'content-security-policy' }[f.type];
  if (hdr) return { kind: 'require-header', header: hdr };
  if (/^exposed-(env-file|git-config|git-head|backup-archive|ds-store|server-status)$/.test(f.type)) return { kind: 'forbid-public-path', path: f.path };
  const ev = f.evidence || {};
  switch (f.type) {
    case 'clickjacking': return { kind: 'require-frame-protection' };
    case 'missing-security-txt': return { kind: 'require-security-txt' };
    case 'exposed-source-map': return { kind: 'forbid-public-source-maps' };
    case 'directory-listing': return { kind: 'forbid-directory-listing' };
    case 'open-redirect': return { kind: 'forbid-open-redirect', parameter: String((/[?&]([^=]+)=/.exec(f.path || '') || [])[1] || 'unknown') };
    case 'reflected-input': return { kind: 'require-output-encoding', parameter: String(ev.parameter || 'unknown') };
    case 'cors-reflection-credentials': case 'cors-null-credentials': case 'cors-reflection': return { kind: 'forbid-cors-origin-reflection-with-credentials' };
    case 'mixed-content-active': case 'mixed-content-passive': return { kind: 'forbid-mixed-content' };
    case 'verbose-error': case 'debug-header': return { kind: 'forbid-stack-traces' };
    case 'cookie-insecure': return { kind: 'require-cookie-flags', flags: ['HttpOnly', 'SameSite', 'Secure'] };
    case 'outdated-library': return ev.library && ev.fixed_in ? { kind: 'forbid-library-below', library: String(ev.library), version: String(ev.fixed_in) } : null; // EOL lines have no fixed version: plan only
    case 'trace-method-advertised': return { kind: 'forbid-http-method', method: 'TRACE' };
    case 'host-header-reflection': return { kind: 'forbid-host-header-reflection' };
    case 'subdomain-takeover-candidate': return ev.name ? { kind: 'forbid-dangling-cname', name: String(ev.name) } : null;
    default: return null;
  }
}

function validateExpectation(e) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return 'not an object';
  const fields = KINDS[e.kind];
  if (!fields) return `unknown or non-tightening expectation kind "${e.kind}"`;
  const keys = Object.keys(e).filter(k => k !== 'kind').sort();
  if (keys.join(',') !== fields.slice().sort().join(',')) return `${e.kind} must have exactly: ${fields.join(', ') || '(no fields)'}`;
  if (e.kind === 'require-header' && !HEADER_VALIDATORS[e.header]) return `require-header: unsupported header "${e.header}"`;
  if (e.kind === 'forbid-public-path' && (typeof e.path !== 'string' || !e.path.startsWith('/'))) return 'forbid-public-path: path must be absolute';
  if (e.kind === 'forbid-http-method' && !['TRACE', 'TRACK'].includes(e.method)) return 'forbid-http-method: TRACE/TRACK only';
  if (e.kind === 'require-cookie-flags' && (!Array.isArray(e.flags) || !e.flags.every(x => ['HttpOnly', 'SameSite', 'Secure'].includes(x)))) return 'require-cookie-flags: flags ⊆ HttpOnly, SameSite, Secure';
  for (const k of keys) if (k !== 'flags' && (typeof e[k] !== 'string' || !e[k] || e[k].length > 300)) return `${e.kind}.${k} must be a non-empty string`;
  return null;
}

const keyOf = (e) => canonicalHash(e).slice(0, 24);

/** Appends PROPOSED lessons for the run's confirmed findings. Returns the new lessons. */
function proposeLessons(stateDir, findings, { privateKeyPem, runStream, toolVersion, now }) {
  const pub = history.publicPemOf(privateKeyPem);
  const existing = new Set();
  const v = history.verifyStream(stateDir, LESSONS_STREAM, pub);
  if (!v.valid && !v.missing) throw Object.assign(new Error(`lessons stream does not verify: ${v.errors.slice(0, 3).join('; ')}`), { code: 'HISTORY_INVALID' });
  for (const p of v.parsed) if (p.observation && p.observation.expectation_key) existing.add(p.observation.expectation_key);
  const added = [];
  for (const f of findings) {
    if (!f.confirmed) continue;
    const exp = expectationFor(f);
    if (!exp || validateExpectation(exp)) continue;
    const k = keyOf(exp);
    if (existing.has(k)) continue;
    existing.add(k);
    const lesson = { lesson_id: `LSN-${k.slice(0, 12)}`, status: 'proposed', expectation: exp, expectation_key: k, learned_from: { finding_type: f.type, severity: f.severity, host: f.host, run_stream: runStream }, references: f.references || [] };
    const e = history.appendEntry(stateDir, LESSONS_STREAM, { kind: 'lesson-proposed', observation: lesson, alerts: [] }, privateKeyPem, { toolVersion, now });
    added.push({ ...lesson, entry_sha256: e.entry_sha256 });
  }
  return added;
}

/** Verified proposed lessons (throws if the lessons chain does not verify). */
function listLessons(stateDir, publicKeyPem) {
  const v = history.verifyStream(stateDir, LESSONS_STREAM, publicKeyPem);
  if (v.missing) return [];
  if (!v.valid) throw Object.assign(new Error(`lessons stream does not verify: ${v.errors.slice(0, 3).join('; ')}`), { code: 'HISTORY_INVALID' });
  return v.parsed.filter(p => p.kind === 'lesson-proposed').map(p => ({ ...p.observation, entry_sha256: p.entry_sha256, recorded_at: p.recorded_at }));
}

/** Operator-reviewed export: only the explicitly approved lesson ids become signed expectations. */
function exportExpectations({ stateDir, privateKeyPem, approve, now }) {
  if (!Array.isArray(approve) || !approve.length) throw new Error('approve at least one lesson id explicitly (there is no approve-all)');
  const pub = history.publicPemOf(privateKeyPem);
  const lessons = listLessons(stateDir, pub);
  const byId = new Map(lessons.map(l => [l.lesson_id, l]));
  const unknown = approve.filter(id => !byId.has(id));
  if (unknown.length) throw new Error(`unknown lesson id(s): ${unknown.join(', ')}`);
  const v = history.verifyStream(stateDir, LESSONS_STREAM, pub);
  const picked = approve.map(id => byId.get(id));
  const doc = {
    schema: EXPECTATIONS_SCHEMA,
    created_at: new Date(now ? now() : Date.now()).toISOString(),
    mode: 'tighten-only',
    expectations: picked.map(l => l.expectation),
    source_lessons: picked.map(l => ({ lesson_id: l.lesson_id, entry_sha256: l.entry_sha256 })),
    lessons_head: { entry_sha256: v.head_entry_sha256, merkle_root: v.merkle_root },
    operator: { key_id: deriveKeyId(pub) }
  };
  const sig = signPayload(doc, privateKeyPem);
  return { ...doc, signature: { algorithm: 'ed25519', signature_base64: sig.signature_base64 } };
}

/** Verifies an expectations document (operator signature, trust ring role, tighten-only kinds). Throws on any problem. */
function loadExpectations(doc, trustRing) {
  if (!doc || doc.schema !== EXPECTATIONS_SCHEMA || doc.mode !== 'tighten-only' || !Array.isArray(doc.expectations)) throw new Error('not a tighten-only hunter policy-expectations document');
  const allowed = ['created_at', 'expectations', 'lessons_head', 'mode', 'operator', 'schema', 'signature', 'source_lessons'];
  for (const k of Object.keys(doc)) if (!allowed.includes(k)) throw new Error(`unknown field "${k}"`);
  const { signature, ...payload } = doc;
  if (!signature || signature.algorithm !== 'ed25519' || !trustRing || !Array.isArray(trustRing.approvers)) throw new Error('unsigned expectations or no trust ring (fail-closed)');
  const a = trustRing.approvers.find(x => x && x.public_key_pem && verifySignature(payload, signature.signature_base64, x.public_key_pem).valid);
  if (!a) throw new Error('expectations signature does not verify against the trust ring');
  if (!isRoleSufficient(a.identity && a.identity.role, REQUIRED_ROLE)) throw new Error(`signer role cannot set security policy (requires ${REQUIRED_ROLE})`);
  for (const e of doc.expectations) { const err = validateExpectation(e); if (err) throw new Error(`expectation rejected: ${err}`); }
  return Object.freeze(doc.expectations.map(e => Object.freeze({ ...e })));
}

/** Union by expectation key: the result is always a superset of `current` (never loosens). */
function mergeTightenOnly(current, incoming) {
  const out = new Map((current || []).map(e => [keyOf(e), e]));
  for (const e of incoming || []) { if (validateExpectation(e)) continue; out.set(keyOf(e), e); }
  return Array.from(out.values());
}

/** Header values set on every route by a vercel.json catch-all rule (lower-case keys). */
function vercelCatchAllHeaders(repoDir) {
  const p = path.join(repoDir, 'vercel.json');
  if (!fs.existsSync(p)) return { present: false, headers: {} };
  const j = JSON.parse(fs.readFileSync(p, 'utf8'));
  const headers = {};
  for (const r of Array.isArray(j.headers) ? j.headers : []) {
    if (!r || !isVercelCatchAll(r.source) || r.has || r.missing) continue;
    for (const h of r.headers || []) if (h && typeof h.key === 'string') headers[h.key.toLowerCase()] = String(h.value);
  }
  return { present: true, headers };
}

/** Checks the header-type expectations against a repository's vercel.json. */
function checkRepoAgainstExpectations(repoDir, expectations) {
  const { headers } = vercelCatchAllHeaders(repoDir);
  const results = [];
  for (const e of expectations) {
    if (e.kind === 'require-header') {
      const v = headers[e.header];
      const r = v ? HEADER_VALIDATORS[e.header](v) : { ok: false, reason: 'not set by a vercel.json catch-all rule' };
      results.push({ expectation: e, ok: r.ok, reason: r.reason });
    } else if (e.kind === 'require-frame-protection') {
      const xfo = headers['x-frame-options']; const fa = headers['content-security-policy'] ? parseCsp(headers['content-security-policy'])['frame-ancestors'] : null;
      const ok = (xfo && validateXfo(xfo).ok) || (fa && validateFrameAncestors(fa).ok);
      results.push({ expectation: e, ok: !!ok, reason: ok ? 'frame protection set' : 'no X-Frame-Options / frame-ancestors' });
    } else results.push({ expectation: e, ok: null, reason: 'needs a live check (hunter run) — not decidable from vercel.json' });
  }
  return { results, failed: results.filter(r => r.ok === false) };
}

module.exports = {
  LESSONS_STREAM, EXPECTATIONS_SCHEMA, KINDS, expectationFor, validateExpectation, proposeLessons, listLessons,
  exportExpectations, loadExpectations, mergeTightenOnly, checkRepoAgainstExpectations, vercelCatchAllHeaders
};
