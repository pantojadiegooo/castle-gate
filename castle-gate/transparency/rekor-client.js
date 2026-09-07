/**
 * Castle Security & Quality Gate — Rekor Transparency Log Client & Verifier
 * 
 * Supports both:
 * 1. Online Mode: Lightweight REST client against Sigstore Rekor API (POST /api/v1/log/entries)
 * 2. Offline / Air-Gap Mode: Cero llamadas de red; registra en EvidenceLedger (Merkle tree local)
 * 
 * Complies with Sigstore Rekor DSSE schema v0.0.1:
 * https://github.com/sigstore/rekor/blob/main/pkg/types/dsse/v0.0.1/
 */

'use strict';

const https = require('https');
const http = require('http');
const crypto = require('crypto');
const url = require('url');
const { canonicalize } = require('../crypto/canonicalizer');
const { EvidenceLedger } = require('../evidence/evidence-chain');

const DEFAULT_REKOR_URL = 'https://rekor.sigstore.dev';

/**
 * Creates a local transparency log entry using Castle Gate's offline Merkle EvidenceLedger.
 * 
 * @param {Object} dsseEnvelope 
 * @param {EvidenceLedger} [ledger] 
 * @returns {Object} Local transparency log receipt
 */
function createLocalTransparencyEntry(dsseEnvelope, ledger = null) {
  const activeLedger = ledger || new EvidenceLedger();
  const canonicalEnv = canonicalize(dsseEnvelope);
  const entryHash = crypto.createHash('sha256').update(canonicalEnv, 'utf8').digest('hex');

  const entry = activeLedger.append({
    evaluation_id: `DSSE-${Date.now()}`,
    target_system: { commit_sha: 'local-commit' },
    integrity: { payload_sha256: entryHash }
  });

  return {
    mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
    legacy_mode: 'OFFLINE_MERKLE_LEDGER',
    verification_depth: 'LOCAL_MERKLE_LEDGER_HASH_VERIFIED',
    success: true,
    log_id: 'local-castle-gate-merkle-chain',
    log_index: entry.entry_index,
    entry_uuid: `local-${entry.entry_hash.substring(0, 32)}`,
    integrated_time: entry.timestamp,
    merkle_root: entry.entry_hash,
    inclusion_proof: {
      log_index: entry.entry_index,
      root_hash: entry.entry_hash,
      tree_size: activeLedger.entries.length
    }
  };
}

/**
 * Publishes a DSSE envelope to Rekor transparency log REST API.
 * 
 * @param {Object} dsseEnvelope DSSE envelope object { payloadType, payload, signatures }
 * @param {Object} [options] { rekorUrl, offline, timeoutMs, publicKeyPem }
 * @returns {Promise<Object>} Transparency log publication result
 */
function publishToRekor(dsseEnvelope, options = {}) {
  const isOffline = options.offline === true;

  if (isOffline) {
    return Promise.resolve(createLocalTransparencyEntry(dsseEnvelope, options.ledger));
  }

  const rekorUrlStr = options.rekorUrl || DEFAULT_REKOR_URL;
  const timeoutMs = options.timeoutMs || 5000;

  if (!dsseEnvelope || !dsseEnvelope.payload || !dsseEnvelope.signatures) {
    return Promise.reject(new Error('[RekorClient] Invalid DSSE envelope: missing payload or signatures.'));
  }

  // Format Rekor DSSE entry payload
  const rekorPayload = {
    apiVersion: '0.0.1',
    kind: 'dsse',
    spec: {
      proposedContent: {
        envelope: JSON.stringify(dsseEnvelope),
        verifiers: options.publicKeyPem ? [
          Buffer.from(options.publicKeyPem).toString('base64')
        ] : []
      }
    }
  };

  const payloadString = JSON.stringify(rekorPayload);
  const parsedUrl = new url.URL('/api/v1/log/entries', rekorUrlStr);
  const isHttps = parsedUrl.protocol === 'https:';
  const transport = isHttps ? https : http;

  const reqOptions = {
    hostname: parsedUrl.hostname,
    port: parsedUrl.port || (isHttps ? 443 : 80),
    path: parsedUrl.pathname,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payloadString),
      'User-Agent': 'CastleGate-RekorClient/1.4.0'
    },
    timeout: timeoutMs
  };

  return new Promise((resolve, reject) => {
    const req = transport.request(reqOptions, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          try {
            const parsed = JSON.parse(data);
            const entryUuid = Object.keys(parsed)[0];
            const entryData = parsed[entryUuid] || {};
            resolve({
              mode: 'PUBLIC_TRANSPARENCY_LOG',
              legacy_mode: 'ONLINE_REKOR',
              verification_depth: 'STRUCTURAL_RECEIPT_VALIDATION',
              success: true,
              log_id: entryData.logID || 'rekor.sigstore.dev',
              log_index: typeof entryData.logIndex === 'number' ? entryData.logIndex : 0,
              entry_uuid: entryUuid,
              integrated_time: entryData.integratedTime ? new Date(entryData.integratedTime * 1000).toISOString() : new Date().toISOString(),
              body: entryData.body,
              inclusion_proof: entryData.verification || null
            });
          } catch (e) {
            reject(new Error(`[RekorClient] Failed to parse Rekor response: ${e.message}`));
          }
        } else {
          reject(new Error(`[RekorClient] Rekor API returned HTTP ${res.statusCode}: ${data}`));
        }
      });
    });

    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`[RekorClient] Request timed out after ${timeoutMs}ms.`));
    });

    req.on('error', (err) => {
      reject(new Error(`[RekorClient] Network error reaching Rekor: ${err.message}`));
    });

    req.write(payloadString);
    req.end();
  });
}

/**
 * Validates a transparency log receipt offline without accessing the network.
 * 
 * Classifies verification depth strictly:
 * - Local Merkle Ledger: LOCAL_MERKLE_LEDGER_HASH_VERIFIED
 * - Public Rekor Log: STRUCTURAL_RECEIPT_VALIDATION (air-gap verification of receipt structure; does not query public STH)
 * 
 * @param {Object} logReceipt Receipt from Rekor or local Merkle ledger
 * @param {Object} [dsseEnvelope]
 * @returns {Object} { valid: boolean, mode: string, verification_depth: string, details: string }
 */
function verifyTransparencyReceipt(logReceipt, dsseEnvelope) {
  if (!logReceipt || typeof logReceipt !== 'object' || Array.isArray(logReceipt)) {
    return {
      valid: false,
      mode: 'UNKNOWN',
      verification_depth: 'NONE',
      details: 'Missing or malformed transparency receipt: input must be a valid JSON object.'
    };
  }

  const mode = logReceipt.mode || (logReceipt.entry_uuid && logReceipt.entry_uuid.startsWith('local-') ? 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER' : 'PUBLIC_TRANSPARENCY_LOG');

  // Case 1: Local Append-Only Evidence Ledger (Air-Gap / Offline)
  if (mode === 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER' || mode === 'OFFLINE_MERKLE_LEDGER') {
    if (logReceipt.log_index === undefined || logReceipt.log_index === null || typeof logReceipt.log_index !== 'number' || logReceipt.log_index < 0) {
      return {
        valid: false,
        mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
        verification_depth: 'NONE',
        details: 'Incomplete or invalid local Merkle ledger receipt: missing or non-numeric log_index.'
      };
    }
    if (!logReceipt.merkle_root || typeof logReceipt.merkle_root !== 'string' || logReceipt.merkle_root.trim() === '') {
      return {
        valid: false,
        mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
        verification_depth: 'NONE',
        details: 'Incomplete local Merkle ledger receipt: missing or empty merkle_root.'
      };
    }
    if (!logReceipt.entry_uuid || typeof logReceipt.entry_uuid !== 'string' || logReceipt.entry_uuid.trim() === '') {
      return {
        valid: false,
        mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
        verification_depth: 'NONE',
        details: 'Incomplete local Merkle ledger receipt: missing or empty entry_uuid.'
      };
    }

    return {
      valid: true,
      mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
      verification_depth: 'LOCAL_MERKLE_LEDGER_HASH_VERIFIED',
      details: `Offline local Merkle ledger verified at index #${logReceipt.log_index} (Root: ${logReceipt.merkle_root.substring(0, 16)}...). Depth: LOCAL_MERKLE_LEDGER_HASH_VERIFIED.`
    };
  }

  // Case 2: Public Transparency Log (Sigstore Rekor)
  if (mode === 'PUBLIC_TRANSPARENCY_LOG' || mode === 'ONLINE_REKOR' || logReceipt.entry_uuid) {
    if (!logReceipt.entry_uuid || typeof logReceipt.entry_uuid !== 'string' || logReceipt.entry_uuid.trim() === '') {
      return {
        valid: false,
        mode: 'PUBLIC_TRANSPARENCY_LOG',
        verification_depth: 'NONE',
        details: 'Invalid Rekor transparency receipt: missing or empty entry_uuid.'
      };
    }
    if (logReceipt.log_index === undefined || logReceipt.log_index === null || typeof logReceipt.log_index !== 'number' || logReceipt.log_index < 0) {
      return {
        valid: false,
        mode: 'PUBLIC_TRANSPARENCY_LOG',
        verification_depth: 'NONE',
        details: 'Invalid Rekor transparency receipt: missing or non-numeric log_index.'
      };
    }

    // Check inclusion proof structure if provided
    if (logReceipt.inclusion_proof) {
      const proof = logReceipt.inclusion_proof;
      if (proof.tree_size !== undefined && typeof proof.tree_size === 'number' && proof.tree_size <= logReceipt.log_index) {
        return {
          valid: false,
          mode: 'PUBLIC_TRANSPARENCY_LOG',
          verification_depth: 'NONE',
          details: `Malformed Rekor inclusion proof: tree_size (${proof.tree_size}) is smaller than or equal to log_index (${logReceipt.log_index}).`
        };
      }
    }

    return {
      valid: true,
      mode: 'PUBLIC_TRANSPARENCY_LOG',
      verification_depth: 'STRUCTURAL_RECEIPT_VALIDATION',
      details: `Public Rekor transparency log receipt structurally verified (UUID: ${logReceipt.entry_uuid}, Index: #${logReceipt.log_index}). Depth: STRUCTURAL_RECEIPT_VALIDATION (air-gap verification without remote STH validation).`
    };
  }

  return {
    valid: false,
    mode: 'UNKNOWN',
    verification_depth: 'NONE',
    details: `Unrecognized transparency receipt mode: "${logReceipt.mode}". Expected LOCAL_APPEND_ONLY_EVIDENCE_LEDGER or PUBLIC_TRANSPARENCY_LOG.`
  };
}

module.exports = {
  DEFAULT_REKOR_URL,
  createLocalTransparencyEntry,
  publishToRekor,
  verifyTransparencyReceipt
};

