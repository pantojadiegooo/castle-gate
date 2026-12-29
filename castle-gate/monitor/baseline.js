/**
 * Castle Gate Monitor — signed baseline (the operator-approved state of the deployed site).
 * File: { "baseline": { schema, site_url, created_at, tool_version, config, observation },
 *         "signature_base64": Ed25519 over RFC 8785(baseline), "key_id": ... }
 * A baseline is only created from an endpoint whose TLS identity validated.
 */

'use strict';

const fs = require('fs');
const { signPayload, verifySignature } = require('../crypto/signer');
const { deriveKeyId } = require('../crypto/signing-key');
const { canonicalHash } = require('../crypto/canonicalizer');

const BASELINE_SCHEMA = 'castle-gate/monitor-baseline/v1';
const MAX_BASELINE_BYTES = 64 * 1024 * 1024;

class BaselineError extends Error {}

function buildBaseline(observation, privateKeyPem, { now } = {}) {
  const v = observation.tls && observation.tls.verified;
  if (!v || !v.ok || !v.authorized || v.identity_error) throw new BaselineError(`refusing to baseline ${observation.site_host}: its TLS identity did not validate`);
  if (!observation.pages || !observation.pages.length) throw new BaselineError(`refusing to baseline ${observation.site_host}: no page could be observed`);
  const baseline = {
    schema: BASELINE_SCHEMA,
    site_url: observation.site_url,
    created_at: new Date(now ? now() : Date.now()).toISOString(),
    tool_version: observation.tool_version,
    config: observation.config,
    observation_sha256: canonicalHash(observation),
    observation
  };
  const sig = signPayload(baseline, privateKeyPem);
  return { baseline, signature_base64: sig.signature_base64, key_id: sig.key_id };
}

function loadBaseline(file, publicKeyPem, siteUrl) {
  let st;
  try { st = fs.lstatSync(file); } catch (e) { throw new BaselineError(`baseline not found: ${file}`); }
  if (!st.isFile()) throw new BaselineError(`${file} is not a regular file (symlinks are not followed)`);
  if (st.size > MAX_BASELINE_BYTES) throw new BaselineError(`${file} exceeds ${MAX_BASELINE_BYTES} bytes`);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new BaselineError(`${file}: ${e.message}`); }
  const b = doc && doc.baseline;
  if (!b || b.schema !== BASELINE_SCHEMA) throw new BaselineError(`${file} is not a ${BASELINE_SCHEMA} document`);
  const v = verifySignature(b, doc.signature_base64, publicKeyPem);
  if (!v.valid) throw new BaselineError(`baseline signature invalid: ${v.error}`);
  if (doc.key_id && doc.key_id !== deriveKeyId(publicKeyPem)) throw new BaselineError('baseline key_id does not match the verification key');
  if (b.observation_sha256 !== canonicalHash(b.observation)) throw new BaselineError('baseline observation digest mismatch');
  if (siteUrl && new URL(siteUrl).href !== new URL(b.site_url).href) throw new BaselineError(`baseline is for ${b.site_url}, not ${siteUrl}`);
  return b;
}

module.exports = { buildBaseline, loadBaseline, BaselineError, BASELINE_SCHEMA };
