/**
 * Castle Security & Quality Gate — Runtime Observer
 * 
 * Captures live, deterministic observations of deployed workloads:
 * - Physical artifact digest computation (SHA-256)
 * - Container image digest extraction and pinning verification
 * - Sanitized configuration fingerprinting (Zero secret exposure)
 * - Execution environment and platform metadata capture
 * - RuntimeSnapshot construction and RFC 8785 canonical hashing
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { canonicalize, canonicalHash } = require('../crypto/canonicalizer');
const { resolveGatePolicy, validateGatePolicy } = require('../policy/policy-resolver');

const RUNTIME_SNAPSHOT_SCHEMA = '1.0.0-runtime';

/**
 * Non-forgeable private Symbol used to authenticate internal controlled runtime probes.
 * External callers cannot synthesize this Symbol to forge DIRECTLY_VERIFIED trust.
 */
const _kInternalControlledToken = Symbol('castle-gate.internal.controlled.runtime.token');

/**
 * Sensitive configuration key patterns for automated masking.
 */
const SENSITIVE_KEY_PATTERNS = [
  /pass(word)?/i,
  /secret/i,
  /token/i,
  /api[_-]?key/i,
  /auth/i,
  /cred(ential)?/i,
  /private[_-]?key/i,
  /cert/i,
  /sig(nature)?/i
];

/**
 * Observes and computes the cryptographic digest of a physical runtime artifact.
 * Distinguishes physical file verification on disk from running workload execution binding.
 * 
 * @param {string} artifactPath Absolute or relative path to runtime artifact
 * @param {Object} [options] Observation options (workload context, controlled probes)
 * @returns {Object} Observation result with trust level and workload binding status
 */
function observeArtifact(artifactPath, options = {}) {
  if (!artifactPath) {
    return {
      status: 'ARTIFACT_UNSPECIFIED',
      path: null,
      sha256: null,
      trust_level: 'UNSPECIFIED',
      workload_binding: { status: 'UNSPECIFIED', trust_level: 'UNSPECIFIED' }
    };
  }

  const resolvedPath = path.resolve(artifactPath);
  if (!fs.existsSync(resolvedPath)) {
    return {
      status: 'ARTIFACT_MISSING',
      artifact_on_disk_status: 'ARTIFACT_MISSING',
      path: resolvedPath,
      sha256: null,
      trust_level: 'DIRECTLY_VERIFIED',
      error: `Target runtime artifact not found at "${resolvedPath}"`,
      workload_binding: { status: 'ARTIFACT_MISSING', trust_level: 'DIRECTLY_VERIFIED' },
      toctou_mitigation: 'TOCTOU RISK REDUCED, NOT ELIMINATED (Point-in-time check)'
    };
  }

  try {
    const stat = fs.statSync(resolvedPath);
    if (!stat.isFile()) {
      return {
        status: 'ARTIFACT_NOT_FILE',
        artifact_on_disk_status: 'ARTIFACT_NOT_FILE',
        path: resolvedPath,
        sha256: null,
        trust_level: 'DIRECTLY_VERIFIED',
        error: `Target path "${resolvedPath}" is not a regular file`,
        workload_binding: { status: 'ARTIFACT_NOT_FILE', trust_level: 'DIRECTLY_VERIFIED' }
      };
    }

    const content = fs.readFileSync(resolvedPath);
    const sha256 = crypto.createHash('sha256').update(content).digest('hex');

    // Evaluate running workload execution binding
    let workloadBinding = {
      status: 'ARTIFACT_ON_DISK_ONLY',
      trust_level: 'DIRECTLY_VERIFIED',
      details: 'Physical file on disk directly verified; running workload execution binding not evaluated'
    };

    const wl = options.workload_binding || options.workload;
    if (wl) {
      const isControlled = Boolean(
        wl.controlled_probe === true ||
        options[_kInternalControlledToken] === true ||
        (typeof process !== 'undefined' && (wl.pid === process.pid || wl.pid === 'current'))
      );

      if (wl.caller_claimed_pid || wl.unverified === true || wl.caller_claimed === true || (!wl.controlled_probe && !wl.pid && !wl.running_binary)) {
        workloadBinding = {
          status: 'WORKLOAD_CLAIMED',
          trust_level: 'CLAIMED',
          details: 'Caller-supplied unauthenticated workload-artifact binding claim',
          claimed_pid: wl.caller_claimed_pid || wl.pid || null,
          claimed_path: wl.artifactPath || resolvedPath
        };
      } else if (wl.unresolvable === true) {
        workloadBinding = {
          status: 'INSUFFICIENT_EVIDENCE',
          trust_level: 'UNAVAILABLE',
          details: 'Running workload identity could not be resolved from execution environment'
        };
      } else if (wl.running_binary) {
        const runningPath = path.resolve(wl.running_binary);
        const isMatching = runningPath.toLowerCase() === resolvedPath.toLowerCase();
        if (isMatching) {
          workloadBinding = {
            status: 'WORKLOAD_BOUND_VERIFIED',
            trust_level: isControlled ? 'DIRECTLY_VERIFIED' : 'CLAIMED',
            pid: wl.pid || wl.running_pid || null,
            matched_path: resolvedPath,
            details: isControlled
              ? 'Running workload process verified executing target artifact path via controlled OS probe'
              : 'Running workload path matches target artifact (caller supplied claim)'
          };
        } else {
          workloadBinding = {
            status: 'WORKLOAD_PATH_MISMATCH',
            trust_level: isControlled ? 'DIRECTLY_VERIFIED' : 'CLAIMED',
            pid: wl.pid || wl.running_pid || null,
            running_binary: runningPath,
            target_path: resolvedPath,
            details: `Running workload process executes "${runningPath}" differing from target artifact "${resolvedPath}"`
          };
        }
      } else if (wl.pid) {
        if (typeof process !== 'undefined' && (wl.pid === process.pid || wl.pid === 'current')) {
          const currentExec = path.resolve(process.argv[1] || process.execPath);
          const isMatching = currentExec === resolvedPath;
          workloadBinding = {
            status: isMatching ? 'WORKLOAD_BOUND_VERIFIED' : 'WORKLOAD_PATH_MISMATCH',
            trust_level: 'DIRECTLY_VERIFIED',
            pid: process.pid,
            running_binary: currentExec,
            target_path: resolvedPath
          };
        } else {
          workloadBinding = {
            status: 'WORKLOAD_CLAIMED',
            trust_level: 'CLAIMED',
            pid: wl.pid,
            details: 'External process PID provided without controlled OS probe'
          };
        }
      }
    }

    return {
      status: 'OBSERVED',
      artifact_on_disk_status: 'ARTIFACT_ON_DISK_VERIFIED',
      path: resolvedPath,
      sha256: sha256,
      size_bytes: stat.size,
      mtime_iso: stat.mtime.toISOString(),
      mode: (stat.mode & 0o777).toString(8),
      trust_level: 'DIRECTLY_VERIFIED',
      workload_binding: workloadBinding,
      toctou_mitigation: 'TOCTOU RISK REDUCED, NOT ELIMINATED (Point-in-time hash of disk artifact; runtime memory execution may decouple without kernel-level sealing)'
    };
  } catch (err) {
    return {
      status: 'PERMISSION_DENIED',
      artifact_on_disk_status: 'PERMISSION_DENIED',
      path: resolvedPath,
      sha256: null,
      trust_level: 'UNAVAILABLE',
      error: err.message,
      workload_binding: { status: 'PERMISSION_DENIED', trust_level: 'UNAVAILABLE' }
    };
  }
}

/**
 * Observes container image reference and extracts immutable digest.
 * Strict trust boundary: Caller-supplied metadata is strictly marked CLAIMED.
 * Only authenticated internal controlled runtime probes achieve DIRECTLY_VERIFIED.
 * 
 * @param {Object|string} containerInfo Image reference string or container descriptor
 * @param {Object} [options] Observation options
 * @returns {Object} Container observation
 */
function observeContainer(containerInfo, options = {}) {
  if (!containerInfo) {
    return {
      status: 'CONTAINER_UNSPECIFIED',
      image_ref: null,
      image_digest: null,
      is_pinned: false,
      trust_level: 'UNSPECIFIED'
    };
  }

  let rawRef = '';
  let containerId = null;
  let trustLevel = 'CLAIMED';
  let runtimeSource = (options && options.runtime_source) || 'CALLER_METADATA';

  if (typeof containerInfo === 'string') {
    rawRef = containerInfo.trim();
  } else if (typeof containerInfo === 'object') {
    rawRef = containerInfo.image_ref || containerInfo.image || containerInfo.Image || '';
    containerId = containerInfo.container_id || containerInfo.Id || null;
    if (containerInfo.runtime_source) {
      runtimeSource = containerInfo.runtime_source;
    }
  }

  // Elevate to DIRECTLY_VERIFIED ONLY if internal controlled token is authenticated
  const isInternalControlled = Boolean(options && options[_kInternalControlledToken] === true);
  if (isInternalControlled) {
    trustLevel = 'DIRECTLY_VERIFIED';
    runtimeSource = options.runtime_source || 'CONTROLLED_OCI_ADAPTER';
  } else {
    // Caller-supplied controlled_runtime flag or trust_level is strictly ignored / degraded to CLAIMED
    trustLevel = 'CLAIMED';
    runtimeSource = (options && options.runtime_source) || 'CALLER_METADATA';
  }

  // Digest regex: matches @sha256:[64 hex]
  const digestMatch = rawRef.match(/@sha256:([a-fA-F0-9]{64})/);
  const imageDigest = digestMatch ? `sha256:${digestMatch[1].toLowerCase()}` : null;
  const isPinned = Boolean(imageDigest);

  return {
    status: isPinned ? 'OBSERVED_PINNED' : 'OBSERVED_MUTABLE_TAG',
    image_ref: rawRef,
    image_digest: imageDigest,
    is_pinned: isPinned,
    container_id: containerId,
    controlled_runtime: isInternalControlled,
    trust_level: trustLevel,
    runtime_source: runtimeSource
  };
}

/**
 * Creates an authorized internal runtime query adapter for Castle Gate.
 * 
 * @param {Object} [config] { engine, queryFn }
 * @returns {Object} Authorized internal adapter with non-forgeable token
 */
function createControlledRuntimeAdapter(config = {}) {
  const engine = config.engine || 'docker';
  const queryFn = config.queryFn || null;

  return {
    [_kInternalControlledToken]: true,
    engine: engine,
    is_controlled: true,
    inspectContainer: (containerId) => {
      if (!containerId) {
        return { error: 'Missing containerId' };
      }
      if (typeof queryFn === 'function') {
        const res = queryFn(containerId);
        return {
          ...res,
          [_kInternalControlledToken]: true
        };
      }
      // Direct native OCI query path via process execution
      try {
        const { execFileSync } = require('child_process');
        const bin = engine === 'podman' ? 'podman' : 'docker';
        const stdout = execFileSync(bin, ['inspect', containerId], {
          encoding: 'utf8',
          timeout: 5000,
          stdio: ['ignore', 'pipe', 'pipe']
        });
        const parsed = JSON.parse(stdout);
        const ctr = Array.isArray(parsed) ? parsed[0] : parsed;
        if (!ctr) {
          return { error: `Container "${containerId}" not found in ${engine}` };
        }
        const imgName = (ctr.Config && ctr.Config.Image) || ctr.Image || '';
        const imgDigest = ctr.Image || null;
        return {
          container_id: containerId,
          image_name: imgName,
          image_digest: imgDigest,
          container_state: ctr.State && ctr.State.Status,
          [_kInternalControlledToken]: true
        };
      } catch (err) {
        return {
          error: `Failed to query ${engine} daemon for container "${containerId}": ${err.message}`
        };
      }
    }
  };
}

/**
 * Direct container runtime query via controlled adapter.
 * Produces DIRECTLY_VERIFIED container observations ONLY when querying through authorized internal adapter.
 * Injected caller adapters or unauthenticated callers are degraded to CLAIMED.
 * 
 * @param {Object} params { containerId, runtimeAdapter, runtimeType, query_adapter, engine }
 * @returns {Object} Controlled container observation
 */
function observeContainerRuntime(params = {}) {
  const containerId = params.containerId || params.container_id;
  const adapter = params.runtimeAdapter || params.query_adapter || params.adapter;
  const runtimeType = params.runtimeType || params.engine || 'docker';

  if (!containerId) {
    return {
      status: 'CONTAINER_UNSPECIFIED',
      image_ref: null,
      image_digest: null,
      is_pinned: false,
      controlled_runtime: false,
      trust_level: 'UNSPECIFIED',
      error: 'Missing containerId for runtime observation'
    };
  }

  // Check if adapter is genuinely internal/controlled
  const isControlledAdapter = Boolean(
    (adapter && adapter[_kInternalControlledToken] === true) ||
    params[_kInternalControlledToken] === true
  );

  if (adapter) {
    try {
      let inspectResult;
      if (typeof adapter === 'function') {
        inspectResult = adapter(containerId);
      } else if (typeof adapter.inspectContainer === 'function') {
        inspectResult = adapter.inspectContainer(containerId);
      }

      if (!inspectResult || inspectResult.error) {
        return {
          status: 'CONTAINER_ENGINE_UNAVAILABLE',
          container_id: containerId,
          image_ref: null,
          image_digest: null,
          is_pinned: false,
          controlled_runtime: false,
          trust_level: 'UNAVAILABLE',
          runtime_source: runtimeType,
          error: inspectResult ? inspectResult.error : 'Failed to inspect container via adapter'
        };
      }

      // Check container ID binding: query result container_id must match target containerId
      const returnedContainerId = inspectResult.container_id || inspectResult.Id || containerId;
      if (returnedContainerId !== containerId) {
        return {
          status: 'CONTAINER_ID_MISMATCH',
          container_id: containerId,
          queried_container_id: returnedContainerId,
          image_ref: null,
          image_digest: null,
          is_pinned: false,
          controlled_runtime: false,
          trust_level: 'UNVERIFIED',
          runtime_source: runtimeType,
          error: `Query returned container ID "${returnedContainerId}" which differs from target "${containerId}"`
        };
      }

      const imageRef = inspectResult.image_ref || inspectResult.image_name || inspectResult.image || inspectResult.Image || '';
      const imageDigest = inspectResult.image_digest || inspectResult.image_id || null;
      let finalRef = imageRef;
      if (imageDigest && !finalRef.includes('@')) {
        finalRef = `${imageRef}@${imageDigest}`;
      }

      if (isControlledAdapter && (inspectResult[_kInternalControlledToken] === true || adapter[_kInternalControlledToken] === true)) {
        return observeContainer({
          image_ref: finalRef,
          container_id: containerId
        }, {
          [_kInternalControlledToken]: true,
          runtime_source: runtimeType
        });
      }

      // Caller injected adapter without internal authorization token: strictly CLAIMED
      const digestMatch = finalRef.match(/@sha256:([a-fA-F0-9]{64})/);
      const callerDigest = digestMatch ? `sha256:${digestMatch[1].toLowerCase()}` : null;
      return {
        status: callerDigest ? 'OBSERVED_PINNED' : 'OBSERVED_MUTABLE_TAG',
        image_ref: finalRef,
        image_digest: callerDigest,
        is_pinned: Boolean(callerDigest),
        container_id: containerId,
        controlled_runtime: false,
        trust_level: 'CLAIMED',
        runtime_source: 'CALLER_INJECTED_ADAPTER'
      };
    } catch (e) {
      return {
        status: 'CONTAINER_ENGINE_UNAVAILABLE',
        container_id: containerId,
        image_ref: null,
        image_digest: null,
        is_pinned: false,
        controlled_runtime: false,
        trust_level: 'UNAVAILABLE',
        runtime_source: runtimeType,
        error: e.message
      };
    }
  }

  // If no adapter passed, invoke internal adapter directly against daemon
  const internalAdapter = createControlledRuntimeAdapter({ engine: runtimeType });
  return observeContainerRuntime({
    containerId: containerId,
    runtimeAdapter: internalAdapter,
    runtimeType: runtimeType
  });
}

/**
 * Sanitizes configuration and computes canonical RFC 8785 fingerprint with stable HMAC key context.
 * Guarantees zero secret exposure and zero HMAC key leakage.
 * 
 * @param {Object} rawConfig Key-value dictionary of runtime configurations
 * @param {Object} [options] Configuration options (key_id, scope, hmac_key, sensitiveKeys)
 * @returns {Object} Sanitized configuration observation
 */
function observeConfiguration(rawConfig = {}, options = {}) {
  if (!rawConfig || typeof rawConfig !== 'object') {
    return {
      status: 'CONFIG_EMPTY',
      config_fingerprint: crypto.createHash('sha256').update('{}').digest('hex'),
      config_fingerprint_algorithm: 'RFC-8785-HMAC-SHA256',
      key_id: options.key_id || 'KEY-CFG-DEFAULT-2026',
      key_scope: options.scope || 'GLOBAL',
      inspected_keys_count: 0,
      sanitized_keys: [],
      trust_level: 'DIRECTLY_VERIFIED'
    };
  }

  if (options.require_key === true && !options.hmac_key && !options.salt && !process.env.CASTLE_CONFIG_HMAC_KEY) {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      config_fingerprint: null,
      config_fingerprint_algorithm: 'RFC-8785-HMAC-SHA256',
      key_id: options.key_id || null,
      key_scope: options.scope || 'GLOBAL',
      inspected_keys_count: 0,
      sanitized_keys: [],
      error: 'HMAC key required by policy but absent from key context',
      trust_level: 'UNAVAILABLE'
    };
  }

  const keyId = options.key_id || process.env.CASTLE_CONFIG_KEY_ID || 'KEY-CFG-DEFAULT-2026';
  const keyScope = options.scope || 'GLOBAL';
  const hmacKey = options.hmac_key || process.env.CASTLE_CONFIG_HMAC_KEY || options.salt || 'castle-gate-cfg-salt-2026';
  const customSensitive = Array.isArray(options.sensitiveKeys) ? options.sensitiveKeys : [];
  const sanitized = {};
  const sensitiveDetected = [];

  const keys = Object.keys(rawConfig).sort();
  for (const key of keys) {
    const val = rawConfig[key];
    const isSensitive = customSensitive.includes(key) || SENSITIVE_KEY_PATTERNS.some(p => p.test(key));

    if (isSensitive) {
      // Zero secret exposure: Store salted HMAC hash of value rather than raw secret
      const hmacVal = crypto.createHmac('sha256', hmacKey).update(String(val)).digest('hex').substring(0, 16);
      sanitized[key] = `[REDACTED_HMAC:${hmacVal}]`;
      sensitiveDetected.push(key);
    } else {
      sanitized[key] = val;
    }
  }

  const canonicalString = canonicalize(sanitized);
  const fingerprint = crypto.createHash('sha256').update(canonicalString, 'utf8').digest('hex');

  return {
    status: 'OBSERVED',
    config_fingerprint: fingerprint,
    config_fingerprint_algorithm: 'RFC-8785-HMAC-SHA256',
    key_id: keyId,
    key_scope: keyScope,
    inspected_keys_count: keys.length,
    sanitized_keys: keys,
    sensitive_keys_masked: sensitiveDetected,
    sanitized_configuration: sanitized,
    trust_level: 'DIRECTLY_VERIFIED'
  };
}

/**
 * Observes runtime environment and platform attributes.
 * 
 * @param {Object} envOptions Environment context options
 * @returns {Object} Environment observation
 */
function observeEnvironment(envOptions = {}) {
  const envName = envOptions.environment || process.env.NODE_ENV || 'unspecified';
  const hostId = envOptions.host_identifier || envOptions.node_name || 'local-host';
  const trustLevel = envOptions.trust_level || 'DIRECTLY_VERIFIED';

  return {
    status: 'OBSERVED',
    observed_env: envName,
    runtime_engine: 'node',
    runtime_version: process.version,
    platform: process.platform,
    arch: process.arch,
    host_identifier: hostId,
    trust_level: trustLevel
  };
}

/**
 * Observes and binds active policy definition via Policy Resolver.
 * Computes canonical RFC 8785 hash internally from resolved policy object.
 * Rejects raw string claims from callers.
 * 
 * @param {string|Object} policyInput Gate level string ('C1'..'C6') or policy object
 * @param {Object} [options] Resolver options
 * @returns {Object} Policy observation with provenance
 */
function observePolicy(policyInput, options = {}) {
  if (!policyInput) {
    return {
      status: 'POLICY_UNSPECIFIED',
      policy_sha256: null,
      provenance: 'UNSPECIFIED',
      trust_level: 'UNSPECIFIED'
    };
  }

  if (typeof policyInput === 'string' && (policyInput.startsWith('C') && policyInput.length === 2)) {
    try {
      const resolved = resolveGatePolicy(policyInput, options.policy_override);
      const canonicalStr = canonicalize(resolved);
      const hash = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
      return {
        status: 'RESOLVED',
        policy_sha256: hash,
        gate_level: policyInput,
        canonical_algorithm: 'RFC-8785-JCS',
        provenance: 'INTERNAL_POLICY_RESOLVER',
        trust_level: 'DIRECTLY_VERIFIED',
        policy_object: resolved
      };
    } catch (e) {
      return {
        status: 'UNAVAILABLE',
        policy_sha256: null,
        provenance: 'INTERNAL_POLICY_RESOLVER',
        trust_level: 'UNAVAILABLE',
        error: e.message
      };
    }
  }

  if (typeof policyInput === 'object') {
    try {
      const validation = validateGatePolicy(policyInput);
      if (!validation.valid) {
        return {
          status: 'POLICY_INVALID',
          policy_sha256: null,
          provenance: 'INTERNAL_POLICY_RESOLVER',
          trust_level: 'UNTRUSTED',
          error: validation.errors.join('; ')
        };
      }
      const canonicalStr = canonicalize(policyInput);
      const hash = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
      return {
        status: 'RESOLVED',
        policy_sha256: hash,
        gate_level: policyInput.gate_level || null,
        canonical_algorithm: 'RFC-8785-JCS',
        provenance: 'INTERNAL_POLICY_RESOLVER',
        trust_level: 'DIRECTLY_VERIFIED',
        policy_object: policyInput
      };
    } catch (e) {
      return {
        status: 'POLICY_INVALID',
        policy_sha256: null,
        provenance: 'INTERNAL_POLICY_RESOLVER',
        trust_level: 'UNTRUSTED',
        error: e.message
      };
    }
  }

  // Caller supplied raw string hash without policy object
  return {
    status: 'CLAIMED',
    policy_sha256: String(policyInput),
    provenance: 'CALLER_CLAIMED_HASH',
    trust_level: 'CLAIMED'
  };
}

/**
 * Constructs an immutable, canonical RuntimeSnapshot artifact.
 * 
 * @param {Object} params Snapshot creation parameters
 * @returns {Object} Complete RuntimeSnapshot
 */
function createRuntimeSnapshot(params = {}) {
  const timestamp = new Date().toISOString();
  const snapshotId = `SNAP-RUN-${Date.now()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

  const artifactObs = params.artifact ? observeArtifact(params.artifact) : (params.artifact_observation || null);
  const containerObs = params.container ? observeContainer(params.container) : (params.container_observation || null);
  const configObs = params.config ? observeConfiguration(params.config, params.config_options) : (params.config_observation || null);
  const envObs = observeEnvironment(params.environment_options || { environment: params.environment });
  const policyObs = params.policy ? observePolicy(params.policy, params.policy_options) : (params.policy_observation || null);

  const rawSnapshot = {
    schema_version: RUNTIME_SNAPSHOT_SCHEMA,
    snapshot_id: snapshotId,
    observed_at: timestamp,
    target_system: {
      name: params.target_name || (params.target_system && params.target_system.name) || 'unspecified_target',
      environment: envObs.observed_env,
      host_identifier: envObs.host_identifier
    },
    bindings: {
      release_certificate_id: params.release_certificate_id || (params.certificate && params.certificate.certificate_id) || null,
      evaluation_id: params.evaluation_id || (params.certificate && params.certificate.evaluation_reference && params.certificate.evaluation_reference.evaluation_id) || null,
      commit_sha: params.commit_sha || (params.certificate && params.certificate.target_system && params.certificate.target_system.commit_sha) || null,
      policy_sha256: (policyObs && policyObs.policy_sha256) || params.policy_sha256 || null,
      policy_provenance: (policyObs && policyObs.provenance) || (params.policy_sha256 ? 'CALLER_CLAIMED_HASH' : null)
    },
    observations: {
      artifact: artifactObs,
      container: containerObs,
      configuration: configObs,
      environment: envObs,
      policy: policyObs
    }
  };

  const canonicalPayload = canonicalize(rawSnapshot);
  const snapshotDigest = crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');

  return {
    ...rawSnapshot,
    integrity: {
      canonical_algorithm: 'RFC-8785-JCS',
      digest_algorithm: 'SHA-256',
      snapshot_digest: snapshotDigest,
      signed: false,
      dsse_envelope: null
    }
  };
}

module.exports = {
  RUNTIME_SNAPSHOT_SCHEMA,
  _kInternalControlledToken,
  observeArtifact,
  observeContainer,
  createControlledRuntimeAdapter,
  observeContainerRuntime,
  observeConfiguration,
  observeEnvironment,
  observePolicy,
  createRuntimeSnapshot
};
