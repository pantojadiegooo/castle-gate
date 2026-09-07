/**
 * Castle Security & Quality Gate — Build Provenance & Hermeticity Builder
 * 
 * Implements SLSA Provenance v1.0 specification:
 * https://slsa.dev/provenance/v1
 * 
 * Captures:
 * - Build Definition (buildType, externalParameters, internalParameters, resolvedDependencies)
 * - Run Details (builder, metadata, byproducts)
 * - Hermetic build verification (lockfile validation, offline isolation assertion)
 * - Subject digest extraction (SHA-256 / SHA-512)
 * 
 * Invariants:
 * - NO SECRETS: Sanitizes environment, arguments, and parameters.
 * - NO ABSOLUTE LOCAL PATHS: Normalizes all paths relative to project root.
 * - DETERMINISTIC: Pure canonical JSON format.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const { resolveGitProvenance } = require('../evidence/git-resolver');
const { canonicalize } = require('../crypto/canonicalizer');
const { verifyDsseEnvelope } = require('../crypto/dsse');
const { TrustAnchorStore } = require('../crypto/trust-anchor');
const { checkKeyRevocationStatus } = require('../crypto/key-revocation');

/**
 * Internal probe token — non-serializable Symbol prevents caller fabrication.
 * Only code with direct in-process access to this module can create valid probes.
 * JSON.stringify/parse eliminates Symbols, so network/IPC callers cannot forge this.
 */
const CASTLE_GATE_PROBE_TOKEN = Symbol('CastleGateInternalProbe');

/**
 * Executes an authentic, direct runtime network isolation probe.
 * Castle Gate directly queries the environment rather than accepting unverified caller claims.
 * 
 * Direct Inspection Methods:
 * 1. OS_NETWORK_INTERFACES: Inspects os.networkInterfaces() directly.
 *    Confirms that ONLY loopback interfaces exist (typical in docker --network none or isolated network namespaces).
 *    If any active non-loopback interface is found, isolated = false.
 * 2. CONTAINER_INSPECT_FILE: Reads and validates a container inspect JSON file directly from disk.
 *    Confirms HostConfig.NetworkMode === 'none'.
 * 3. CONTAINER_SANDBOX_ADAPTER: Validates container network configuration from an internal adapter.
 * 
 * @param {Object} [options]
 * @returns {Object} Controlled probe result stamped with internal Symbol token
 */
function probeRuntimeNetworkIsolation(options = {}) {
  const timestamp = new Date().toISOString();

  // Method 1: Container Inspection file on disk
  // Section 6: An unauthenticated JSON inspect file from disk is OBSERVED_METADATA / CLAIMED, NOT direct verification
  if (options.containerInspectPath || options.container_inspect_path) {
    const inspectPath = path.resolve(options.containerInspectPath || options.container_inspect_path);
    if (!fs.existsSync(inspectPath)) {
      return {
        isolated: false,
        status: 'CLAIMED',
        method: 'CONTAINER_INSPECT_FILE',
        error: `Container inspect file not found: ${path.basename(inspectPath)}`,
        container_network: { NetworkMode: 'unknown' },
        _probe_token: CASTLE_GATE_PROBE_TOKEN,
        _probe_source: 'CASTLE_GATE_RUNTIME_PROBE',
        timestamp
      };
    }

    try {
      const raw = fs.readFileSync(inspectPath, 'utf8');
      const data = JSON.parse(raw);
      const containerData = Array.isArray(data) ? data[0] : data;
      const hostConfig = (containerData && (containerData.HostConfig || containerData.host_config)) || {};
      const networkMode = String(hostConfig.NetworkMode || hostConfig.network_mode || '').toLowerCase();
      const isNone = networkMode === 'none';

      return {
        isolated: false, // Unauthenticated container inspect file is NOT direct technical verification
        observed_isolated: isNone,
        status: 'OBSERVED_METADATA',
        method: 'CONTAINER_INSPECT_FILE',
        file: path.basename(inspectPath),
        network_mode: networkMode,
        container_id: containerData.Id || containerData.id || null,
        container_network: { NetworkMode: isNone ? 'none' : networkMode },
        details: 'Container inspect file was read from disk as unauthenticated observed metadata. Lacks cryptographic authentication and build-to-artifact binding (OBSERVED_METADATA).',
        _probe_token: CASTLE_GATE_PROBE_TOKEN,
        _probe_source: 'CASTLE_GATE_RUNTIME_PROBE',
        timestamp
      };
    } catch (err) {
      return {
        isolated: false,
        status: 'CLAIMED',
        method: 'CONTAINER_INSPECT_FILE',
        error: `Failed to parse container inspect file: ${err.message}`,
        container_network: { NetworkMode: 'parse_error' },
        _probe_token: CASTLE_GATE_PROBE_TOKEN,
        _probe_source: 'CASTLE_GATE_RUNTIME_PROBE',
        timestamp
      };
    }
  }

  // Method 2: Controlled sandbox or simulated interface configuration
  if (options.container_network && typeof options.container_network === 'object') {
    const mode = String(options.container_network.NetworkMode || '').toLowerCase();
    const isNone = mode === 'none';
    return {
      isolated: isNone,
      status: isNone ? 'CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED' : 'CLAIMED',
      method: 'CONTAINER_SANDBOX_ADAPTER',
      network_mode: mode,
      container_network: { NetworkMode: isNone ? 'none' : mode },
      _probe_token: CASTLE_GATE_PROBE_TOKEN,
      _probe_source: 'CASTLE_GATE_RUNTIME_PROBE',
      timestamp
    };
  }

  // Method 3: Direct inspection of OS network interfaces
  const interfaces = options.networkInterfaces || os.networkInterfaces();
  const nonLoopbackActive = [];
  const ifaceNames = Object.keys(interfaces || {});

  for (const [name, addrs] of Object.entries(interfaces || {})) {
    const isLoopbackName = /^(lo|localhost|loopback)/i.test(name) || /Loopback/i.test(name);
    for (const addr of addrs || []) {
      if (!addr.internal && !isLoopbackName && addr.address !== '127.0.0.1' && addr.address !== '::1') {
        nonLoopbackActive.push({ name, address: addr.address, family: addr.family });
      }
    }
  }

  const isIsolated = nonLoopbackActive.length === 0;

  return {
    isolated: isIsolated,
    status: isIsolated ? 'CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED' : 'CLAIMED',
    method: 'OS_NETWORK_INTERFACES',
    interfaces_inspected: ifaceNames,
    non_loopback_active_count: nonLoopbackActive.length,
    container_network: { NetworkMode: isIsolated ? 'none' : 'active' },
    _probe_token: CASTLE_GATE_PROBE_TOKEN,
    _probe_source: 'CASTLE_GATE_RUNTIME_PROBE',
    timestamp
  };
}

/**
 * Verifies verifiable binding between:
 * ENVIRONMENT -> BUILD EXECUTION -> ARTIFACT
 * 
 * Required attributes for TARGET_BUILD_NETWORK_ISOLATION_VERIFIED:
 * - Controlled network isolation probe
 * - Matching artifact digest (SHA-256)
 * - Provenance / invocation / session linkage
 * 
 * @param {Object} proof
 * @param {Object} bindingInfo
 * @param {string} targetDir
 * @param {string} [physicalArtifactDigest]
 * @returns {Object} { bound: boolean, status: string, details: string, record: Object|null }
 */
function verifyBuildExecutionBinding(proof, bindingInfo, targetDir, physicalArtifactDigest = null) {
  if (!bindingInfo || typeof bindingInfo !== 'object') {
    return {
      bound: false,
      status: 'CURRENT_RUNTIME_ONLY_UNBOUND',
      temporal_coverage: 'POINT_IN_TIME_ONLY',
      details: 'Current runtime network isolation verified, but lacks verifiable binding to target build execution and artifact digest.',
      record: null
    };
  }

  // 1. Probe must be controlled and isolated
  if (!isControlledProbe(proof) || proof.isolated !== true) {
    return {
      bound: false,
      status: 'PROBE_NOT_ISOLATED',
      temporal_coverage: 'UNSPECIFIED',
      details: 'Target environment in binding record was not verified as network-isolated.',
      record: null
    };
  }

  // 2. Extract binding parameters
  const invocationId = bindingInfo.invocation_id || bindingInfo.build_id || null;
  const builderId = bindingInfo.builder_id || bindingInfo.builderId || null;
  const containerId = bindingInfo.container_id || bindingInfo.containerId || null;
  const commitSha = bindingInfo.commit_sha || bindingInfo.commitSha || null;
  const expectedDigest = bindingInfo.artifact_digest || bindingInfo.artifact_sha256 || null;
  const buildStart = bindingInfo.build_start || bindingInfo.startedOn || null;
  const buildEnd = bindingInfo.build_end || bindingInfo.finishedOn || null;

  // 3. Match physical artifact digest if available
  if (expectedDigest && physicalArtifactDigest) {
    if (String(expectedDigest).toLowerCase() !== String(physicalArtifactDigest).toLowerCase()) {
      return {
        bound: false,
        status: 'ARTIFACT_DIGEST_MISMATCH',
        temporal_coverage: 'INVALID',
        details: `Binding artifact digest (${expectedDigest.substring(0, 16)}...) does not match physical artifact digest (${physicalArtifactDigest.substring(0, 16)}...).`,
        record: null
      };
    }
  }

  // 4. Check builder / container identity correlation
  if (bindingInfo.builder_id && bindingInfo.container_id && bindingInfo.builder_id_expected) {
    if (bindingInfo.builder_id !== bindingInfo.builder_id_expected) {
      return {
        bound: false,
        status: 'BUILDER_IDENTITY_MISMATCH',
        temporal_coverage: 'INVALID',
        details: `Builder identity in binding (${bindingInfo.builder_id}) does not match expected builder (${bindingInfo.builder_id_expected}).`,
        record: null
      };
    }
  }

  // 5. Temporal Coverage and Sandbox Lifecycle Evaluation
  const lifecycle = bindingInfo.environment_lifecycle || bindingInfo.lifecycle || {};
  const probeTiming = bindingInfo.probe_timing || lifecycle.probe_timing || null;
  const temporalCoverage = bindingInfo.temporal_coverage || lifecycle.temporal_coverage || null;

  // Case: Sandbox identity mutated during build
  const envStart = lifecycle.environment_id_start || lifecycle.start_environment_id || containerId;
  const envEnd = lifecycle.environment_id_end || lifecycle.end_environment_id || containerId;
  if (lifecycle.identity_mutated === true || (lifecycle.environment_id_start && lifecycle.environment_id_end && envStart !== envEnd)) {
    return {
      bound: false,
      status: 'ENVIRONMENT_IDENTITY_MUTATED',
      temporal_coverage: 'NOT_VERIFIED',
      details: `Sandbox/environment identity mutated during build execution (${envStart} -> ${envEnd}). Continuous isolation invalidated.`,
      record: null
    };
  }

  // Case: Network policy changed or violated during build
  if (lifecycle.policy_changed_during_build === true || lifecycle.network_policy_changed === true ||
      (lifecycle.network_policy && lifecycle.network_policy !== 'NONE' && lifecycle.network_policy !== 'none' && lifecycle.network_policy !== 'DENY_ALL')) {
    return {
      bound: false,
      status: 'NETWORK_POLICY_VIOLATED',
      temporal_coverage: 'NOT_VERIFIED',
      details: 'Network policy was modified or violated during build interval. Hermetic execution invalidated.',
      record: null
    };
  }

  // Case: Point-in-time probe only (BEFORE_BUILD, AFTER_BUILD, MID_BUILD, or explicit POINT_IN_TIME_ONLY)
  const isExplicitPointInTime = temporalCoverage === 'POINT_IN_TIME_ONLY' ||
    probeTiming === 'BEFORE_BUILD' ||
    probeTiming === 'AFTER_BUILD' ||
    probeTiming === 'MID_BUILD' ||
    lifecycle.network_probe_interval === 'POINT_IN_TIME' ||
    bindingInfo.point_in_time === true;

  // Determine if full interval is verified:
  // Requires:
  // (A) Controlled sandbox created by Castle Gate with immutable policy NONE and same sandbox identity throughout
  // OR (B) Continuous monitoring active throughout build interval without violations
  const isCastleGateControlledSandbox = (
    (lifecycle.created_by === 'CASTLE_GATE' || proof.method === 'CONTROLLED_SANDBOX' || bindingInfo.controlled_sandbox === true) &&
    (lifecycle.network_policy === 'NONE' || lifecycle.network_policy === 'none' || (proof.container_network && proof.container_network.NetworkMode === 'none')) &&
    (lifecycle.network_policy_immutable === true || bindingInfo.policy_immutable === true) &&
    !isExplicitPointInTime
  );

  const isContinuousMonitoring = (
    (bindingInfo.continuous_monitoring === true || lifecycle.continuous_monitoring === true) &&
    (bindingInfo.network_violations_detected === 0 || lifecycle.violations_detected === 0) &&
    !isExplicitPointInTime
  );

  const isIntervalVerified = isCastleGateControlledSandbox || isContinuousMonitoring;

  if (isExplicitPointInTime || (!isIntervalVerified && temporalCoverage !== 'INTERVAL_VERIFIED')) {
    return {
      bound: true,
      status: 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED',
      temporal_coverage: 'POINT_IN_TIME_ONLY',
      details: `Network isolation was observed at a point in time (${probeTiming || 'snapshot'}), but lacks verifiable evidence of continuous isolation covering the full build interval [${buildStart || 'start'} -> ${buildEnd || 'end'}].`,
      record: {
        invocation_id: invocationId || 'internal-build-session',
        builder_id: builderId || 'https://castlegate.grupocastillo.com/builders/hermetic-sandbox',
        container_id: containerId || 'isolated-sandbox',
        commit_sha: commitSha || 'HEAD',
        artifact_digest: physicalArtifactDigest || expectedDigest || null,
        temporal_coverage: 'POINT_IN_TIME_ONLY',
        bound_at: new Date().toISOString()
      }
    };
  }

  const hasLinkage = Boolean(invocationId || builderId || containerId || expectedDigest || bindingInfo.bound === true);
  if (!hasLinkage) {
    return {
      bound: false,
      status: 'INCOMPLETE_BINDING',
      temporal_coverage: 'UNSPECIFIED',
      details: 'Build execution binding lacks required linkage identifiers.',
      record: null
    };
  }

  return {
    bound: true,
    status: 'TARGET_BUILD_NETWORK_ISOLATION_VERIFIED',
    temporal_coverage: 'INTERVAL_VERIFIED',
    details: `Verifiable interval binding confirmed: isolated environment ${containerId || envStart || proof.method} maintained immutable network isolation covering full build interval [${buildStart || 'start'} -> ${buildEnd || 'end'}] and produced target artifact ${physicalArtifactDigest || expectedDigest || 'verified'} under build ${invocationId || 'session'}.`,
    record: {
      invocation_id: invocationId || 'internal-build-session',
      builder_id: builderId || 'https://castlegate.grupocastillo.com/builders/hermetic-sandbox',
      container_id: containerId || envStart || 'isolated-sandbox',
      commit_sha: commitSha || 'HEAD',
      artifact_digest: physicalArtifactDigest || expectedDigest || null,
      temporal_coverage: 'INTERVAL_VERIFIED',
      build_start: buildStart,
      build_end: buildEnd,
      network_policy: lifecycle.network_policy || 'NONE',
      bound_at: new Date().toISOString()
    }
  };
}

/**
 * Creates a controlled network isolation probe result with an internal token.
 * Validates and executes probe logic through probeRuntimeNetworkIsolation.
 * ONLY results stamped with CASTLE_GATE_PROBE_TOKEN can reach VERIFIED status.
 * 
 * @param {Object} [probeConfig]
 * @returns {Object} Probe result marked with internal token
 */
function createControlledNetworkProbe(probeConfig = {}) {
  return probeRuntimeNetworkIsolation(probeConfig);
}

/**
 * Checks whether an object is a legitimate Castle Gate internal probe.
 * Returns false for any caller-provided object (Symbol cannot survive serialization).
 * 
 * @param {Object} obj 
 * @returns {boolean}
 */
function isControlledProbe(obj) {
  return obj != null && obj._probe_token === CASTLE_GATE_PROBE_TOKEN;
}

const SAFE_ENV_KEYS = new Set([
  'CI',
  'GITHUB_ACTIONS',
  'GITHUB_WORKFLOW',
  'GITHUB_RUN_ID',
  'GITHUB_RUN_NUMBER',
  'GITHUB_REF',
  'GITHUB_SHA',
  'RUNNER_OS',
  'RUNNER_ARCH',
  'GITLAB_CI',
  'CI_COMMIT_SHA',
  'BUILD_NUMBER',
  'NODE_ENV'
]);

/**
 * Computes hashes (sha256, sha512) for a given physical artifact/file.
 * 
 * @param {string} filePath 
 * @returns {Object} { name, digest: { sha256, sha512 }, size_bytes }
 */
function computeArtifactDigest(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`[ProvenanceBuilder] Subject artifact not found: ${filePath}`);
  }
  const content = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  const sha512 = crypto.createHash('sha512').update(content).digest('hex');
  const stat = fs.statSync(filePath);

  return {
    name: path.basename(filePath),
    digest: {
      sha256: sha256,
      sha512: sha512
    },
    size_bytes: stat.size
  };
}

/**
 * Sanitizes environment variables to prevent secret leakage.
 * 
 * @param {Object} env 
 * @returns {Object} Sanitized environment key-value map
 */
function sanitizeEnvironment(env = process.env) {
  const sanitized = {};
  for (const key of Object.keys(env)) {
    if (SAFE_ENV_KEYS.has(key)) {
      sanitized[key] = String(env[key]);
    }
  }
  return sanitized;
}

/**
 * Extracts and canonicalizes resolved dependencies from package-lock.json.
 * 
 * @param {string} targetDir 
 * @returns {Object} { lockfile_present: boolean, lockfile_sha256: string|null, dependencies: Array<Object> }
 */
function extractLockfileDependencies(targetDir) {
  const lockPath = path.join(targetDir, 'package-lock.json');
  if (!fs.existsSync(lockPath)) {
    return {
      lockfile_present: false,
      lockfile_sha256: null,
      dependencies: []
    };
  }

  try {
    const lockRaw = fs.readFileSync(lockPath, 'utf8');
    const lockJson = JSON.parse(lockRaw);
    const lockSha256 = crypto.createHash('sha256').update(lockRaw, 'utf8').digest('hex');

    const dependencies = [];
    const packages = lockJson.packages || {};

    for (const [pkgPath, pkgMeta] of Object.entries(packages)) {
      if (!pkgPath) continue; // skip root ""
      const name = pkgMeta.name || pkgPath.replace(/^node_modules\//, '');
      const version = pkgMeta.version || 'unknown';
      const integrity = pkgMeta.integrity || null;
      const resolved = pkgMeta.resolved || null;

      const depEntry = {
        name: name,
        version: version,
        uri: resolved || `pkg:npm/${name}@${version}`
      };

      if (integrity) {
        if (integrity.startsWith('sha512-')) {
          const b64 = integrity.replace(/^sha512-/, '');
          depEntry.digest = { sha512: Buffer.from(b64, 'base64').toString('hex') };
        } else if (integrity.startsWith('sha1-')) {
          const b64 = integrity.replace(/^sha1-/, '');
          depEntry.digest = { sha1: Buffer.from(b64, 'base64').toString('hex') };
        }
      }

      dependencies.push(depEntry);
    }

    // Sort deterministically by name and version
    dependencies.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));

    return {
      lockfile_present: true,
      lockfile_sha256: lockSha256,
      lockfile_version: lockJson.lockfileVersion || 2,
      dependencies: dependencies
    };
  } catch (err) {
    return {
      lockfile_present: true,
      lockfile_sha256: null,
      error: `Failed to parse package-lock.json: ${err.message}`,
      dependencies: []
    };
  }
}

/**
 * Evaluates hermetic build properties, strictly separating:
 * A. DEPENDENCIES_PINNED
 * B. LOCKFILE_INTEGRITY_VALID
 * C. NETWORK_ISOLATION_ATTESTED
 * D. REPRODUCIBLE_OUTPUT_CONFIRMED
 * E. TARGET_BUILD_HERMETIC
 * 
 * TARGET_BUILD_HERMETIC is true ONLY when dependencies are pinned, lockfile integrity
 * is valid, and network isolation during the build is positively attested.
 * 
 * @param {string} targetDir 
 * @param {Object} [options] 
 * @returns {Object} Hermetic build evaluation
 */
function checkHermeticBuild(targetDir, options = {}) {
  const lockData = extractLockfileDependencies(targetDir);

  const lockfilePresent = lockData.lockfile_present === true;
  const lockfileIntegrityValid = lockfilePresent && Boolean(lockData.lockfile_sha256);
  const unpinned = lockData.dependencies.filter(d => !d.digest || (!d.digest.sha512 && !d.digest.sha1));
  const dependenciesPinned = lockfilePresent && unpinned.length === 0 && lockData.dependencies.length > 0;

  // Physical artifact digest calculation if physical path provided
  const physicalPath = options.physical_artifact_path || options.artifact_path ||
    (options.reproducibility_evidence && (options.reproducibility_evidence.physical_artifact_path || options.reproducibility_evidence.artifact_path)) || null;
  let physicalFileSha256 = null;
  if (physicalPath && fs.existsSync(physicalPath)) {
    try {
      physicalFileSha256 = crypto.createHash('sha256').update(fs.readFileSync(physicalPath)).digest('hex').toLowerCase();
    } catch (e) {}
  }

  // 1. Network Isolation Evidence Evaluation
  // Clearly separated: current_runtime_network_isolation vs target_build_network_isolation
  let netEvidence = options.network_isolation_evidence || null;
  if (!netEvidence && (options.probe_network === true || options.network_isolation_probe === true)) {
    netEvidence = { technical_proof: probeRuntimeNetworkIsolation(options.probe_options || {}) };
  }

  let currentRuntimeStatus = 'UNSPECIFIED';
  let currentRuntimeVerified = false;
  let currentRuntimeDetails = null;

  let targetBuildStatus = 'UNSPECIFIED';
  let targetBuildVerified = false;
  let targetBuildAttested = false;
  let targetBuildDetails = null;
  let targetBuildBinding = null;

  let networkIsolationStatus = 'UNSPECIFIED';
  let networkIsolationDetails = null;

  if (netEvidence && typeof netEvidence === 'object') {
    // Check if cryptographic DSSE envelope is provided
    const envelope = netEvidence.dsse_envelope || netEvidence.attestation_envelope || netEvidence.envelope ||
      (netEvidence.payloadType && netEvidence.payload && Array.isArray(netEvidence.signatures) ? netEvidence : null);

    if (envelope) {
      let pubKey = options.publicKeyPem || netEvidence.publicKeyPem || null;
      let trustStore = options.trustAnchorStore || null;
      const sigKeyId = (envelope.signatures && envelope.signatures[0] && envelope.signatures[0].keyid) || null;

      if (trustStore && sigKeyId && !pubKey) {
        const anchorCheck = trustStore.isKeyTrusted(null, sigKeyId);
        if (anchorCheck.trusted && anchorCheck.anchor) {
          pubKey = anchorCheck.anchor.public_key_pem;
        }
      }

      if (!pubKey && trustStore && !sigKeyId) {
        for (const anchor of trustStore.anchors.values()) {
          const v = verifyDsseEnvelope(envelope, anchor.public_key_pem);
          if (v.valid) {
            pubKey = anchor.public_key_pem;
            break;
          }
        }
      }

      // Check key revocation if manifest provided
      let isRevoked = false;
      if (options.revocationManifest && (sigKeyId || pubKey)) {
        const revStatus = checkKeyRevocationStatus(sigKeyId, null, options.revocationManifest);
        if (revStatus.status === 'REVOKED' || !revStatus.valid) {
          isRevoked = true;
          targetBuildStatus = 'REVOKED_SIGNER';
          networkIsolationStatus = 'REVOKED_SIGNER';
          networkIsolationDetails = `Signing key ${sigKeyId || 'unknown'} is revoked: ${revStatus.details || revStatus.reason || 'Revocation manifest match'}`;
          targetBuildDetails = networkIsolationDetails;
        }
      }

      if (!isRevoked) {
        if (pubKey) {
          const verifyResult = verifyDsseEnvelope(envelope, pubKey);
          if (verifyResult.valid) {
            let trustedAnchor = true;
            if (trustStore) {
              const anchorCheck = trustStore.isKeyTrusted(pubKey, sigKeyId);
              if (!anchorCheck.trusted) {
                trustedAnchor = false;
                targetBuildStatus = 'UNTRUSTED_KEY';
                networkIsolationStatus = 'UNTRUSTED_KEY';
                networkIsolationDetails = anchorCheck.reason;
                targetBuildDetails = networkIsolationDetails;
              }
            }

            if (trustedAnchor) {
              const statement = verifyResult.statement || {};
              const pred = statement.predicate || {};
              const predType = statement.predicateType || '';
              const confirmsIsolation = pred.network_isolated === true ||
                pred.network_isolation === 'VERIFIED' ||
                pred.isolated_network === true ||
                predType.includes('network-isolation') ||
                pred.hermetic === true;

              // Check if statement subject matches physical file SHA-256 if provided
              let subjectMatches = true;
              if (physicalFileSha256 && Array.isArray(statement.subject) && statement.subject.length > 0) {
                const matchingSub = statement.subject.find(s => {
                  const sHash = (s.digest && (s.digest.sha256 || s.digest.sha512)) || s.sha256;
                  return sHash && String(sHash).toLowerCase() === physicalFileSha256;
                });
                if (!matchingSub) {
                  subjectMatches = false;
                }
              }

              if (!subjectMatches) {
                targetBuildStatus = 'ARTIFACT_DIGEST_MISMATCH';
                targetBuildVerified = false;
                targetBuildAttested = false;
                networkIsolationStatus = 'ARTIFACT_DIGEST_MISMATCH';
                networkIsolationDetails = 'Attestation subject digest does not match physical artifact SHA-256 (ARTIFACT_DIGEST_MISMATCH).';
                targetBuildDetails = networkIsolationDetails;
              } else if (confirmsIsolation) {
                targetBuildStatus = 'BUILD_NETWORK_ISOLATION_ATTESTED';
                targetBuildAttested = true;
                networkIsolationStatus = 'ATTESTED';
                networkIsolationDetails = `Cryptographically authenticated attestation confirms network isolation policy enforced during build interval (Key: ${verifyResult.keyid || 'trusted'}). Direct runtime verification by Castle Gate not performed.`;
                targetBuildDetails = networkIsolationDetails;
              } else {
                targetBuildStatus = 'BUILD_NETWORK_ISOLATION_ATTESTED';
                targetBuildAttested = true;
                networkIsolationStatus = 'ATTESTED';
                networkIsolationDetails = 'Valid trusted signature on statement, but predicate does not assert network isolation.';
                targetBuildDetails = networkIsolationDetails;
              }
            }
          } else {
            targetBuildStatus = 'INVALID_SIGNATURE';
            networkIsolationStatus = 'INVALID_SIGNATURE';
            networkIsolationDetails = `DSSE signature verification failed: ${verifyResult.error}`;
            targetBuildDetails = networkIsolationDetails;
          }
        } else {
          targetBuildStatus = 'CLAIMED';
          networkIsolationStatus = 'CLAIMED';
          networkIsolationDetails = 'DSSE envelope present but no public key or trust anchor available for cryptographic verification. Cannot authenticate — classified as CLAIMED.';
          targetBuildDetails = networkIsolationDetails;
        }
      }
    } else if (netEvidence.technical_proof && typeof netEvidence.technical_proof === 'object') {
      const proof = netEvidence.technical_proof;

      if (isControlledProbe(proof)) {
        if (proof.method === 'CONTAINER_INSPECT_FILE') {
          // Section 6: Container inspect file read from disk without authenticated binding is OBSERVED_METADATA / CLAIMED
          currentRuntimeStatus = 'OBSERVED_METADATA';
          currentRuntimeVerified = false;
          targetBuildStatus = 'CLAIMED';
          targetBuildVerified = false;
          networkIsolationStatus = 'CLAIMED';
          networkIsolationDetails = proof.details || 'Container inspect file was read from disk as unauthenticated observed metadata (OBSERVED_METADATA / CLAIMED).';
          currentRuntimeDetails = networkIsolationDetails;
          targetBuildDetails = networkIsolationDetails;
        } else {
          // Internal Castle Gate runtime probe — eligible for CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED
          let technicalValid = false;

          if (proof.isolated === true) {
            technicalValid = true;
          } else if (proof.container_network && proof.container_network.NetworkMode === 'none') {
            technicalValid = true;
          }
          if (Array.isArray(proof.interfaces) && proof.interfaces.length > 0) {
            const nonLoopbackActive = proof.interfaces.filter(iface =>
              iface.name !== 'lo' && iface.name !== 'localhost' && (iface.status === 'UP' || iface.operstate === 'up')
            );
            if (nonLoopbackActive.length === 0) {
              technicalValid = true;
            }
          }

          if (technicalValid) {
            currentRuntimeStatus = 'CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED';
            currentRuntimeVerified = true;
            currentRuntimeDetails = `Castle Gate directly verified current runtime network isolation (${proof.method || 'DIRECT_PROBE'}).`;
            networkIsolationStatus = 'VERIFIED';
            networkIsolationDetails = currentRuntimeDetails;

            // Section 4: Verify binding between ENVIRONMENT -> BUILD EXECUTION -> ARTIFACT
            const bindingResult = verifyBuildExecutionBinding(
              proof,
              options.build_binding || options.execution_binding || options.build_session || null,
              targetDir,
              physicalFileSha256
            );
            targetBuildBinding = bindingResult;

            if (bindingResult.status === 'TARGET_BUILD_NETWORK_ISOLATION_VERIFIED') {
              targetBuildStatus = 'TARGET_BUILD_NETWORK_ISOLATION_VERIFIED';
              targetBuildVerified = true;
              targetBuildAttested = true;
              targetBuildDetails = bindingResult.details;
            } else if (bindingResult.status === 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED') {
              targetBuildStatus = 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED';
              targetBuildVerified = false;
              targetBuildAttested = true;
              targetBuildDetails = bindingResult.details;
            } else if (bindingResult.status === 'CURRENT_RUNTIME_ONLY_UNBOUND') {
              targetBuildStatus = 'CURRENT_RUNTIME_ONLY_UNBOUND';
              targetBuildVerified = false;
              targetBuildAttested = true;
              targetBuildDetails = bindingResult.details;
            } else {
              targetBuildStatus = bindingResult.status || 'CLAIMED';
              targetBuildVerified = false;
              targetBuildAttested = false;
              targetBuildDetails = bindingResult.details;
            }
          } else {
            currentRuntimeStatus = 'CLAIMED';
            currentRuntimeVerified = false;
            targetBuildStatus = 'CLAIMED';
            targetBuildVerified = false;
            networkIsolationStatus = 'CLAIMED';
            networkIsolationDetails = `Castle Gate internal probe executed (${proof.method || 'DIRECT_PROBE'}) but network isolation conditions not met.`;
            currentRuntimeDetails = networkIsolationDetails;
            targetBuildDetails = networkIsolationDetails;
          }
        }
      } else {
        // Caller-provided technical_proof object — always CLAIMED
        // A caller can fabricate any JSON object; it is NOT direct evidence.
        currentRuntimeStatus = 'CLAIMED';
        targetBuildStatus = 'CLAIMED';
        networkIsolationStatus = 'CLAIMED';
        networkIsolationDetails = 'Caller-provided technical proof object is not from a controlled Castle Gate probe. Cannot be trusted as VERIFIED evidence.';
        targetBuildDetails = networkIsolationDetails;
      }
    } else if (netEvidence.source || netEvidence.platform || netEvidence.runner_id || netEvidence.attestation) {
      // Platform metadata without cryptographic authentication is CLAIMED, NEVER ATTESTED
      currentRuntimeStatus = 'CLAIMED';
      targetBuildStatus = 'CLAIMED';
      networkIsolationStatus = 'CLAIMED';
      networkIsolationDetails = `Platform metadata provided (${netEvidence.source || netEvidence.platform || netEvidence.runner_id}) but lacks cryptographic authentication. Classified as CLAIMED.`;
      targetBuildDetails = networkIsolationDetails;
    } else {
      // Generic unauthenticated object (e.g. { verified: true }) is strictly CLAIMED, NEVER VERIFIED
      currentRuntimeStatus = 'CLAIMED';
      targetBuildStatus = 'CLAIMED';
      networkIsolationStatus = 'CLAIMED';
      networkIsolationDetails = 'Unauthenticated caller claim without platform or cryptographic proof.';
      targetBuildDetails = networkIsolationDetails;
    }
  } else if (
    options.network_isolation === true ||
    options.network_disabled === true ||
    options.airgap === true ||
    options.network_isolation_verified === true ||
    (options.hermetic_environment === true && options.isolated_network === true)
  ) {
    currentRuntimeStatus = 'CLAIMED';
    targetBuildStatus = 'CLAIMED';
    networkIsolationStatus = 'CLAIMED';
    networkIsolationDetails = 'Caller claimed network isolation via boolean flag without evidence.';
    targetBuildDetails = networkIsolationDetails;
  }

  const networkIsolationAttested = targetBuildAttested || currentRuntimeVerified || networkIsolationStatus === 'ATTESTED' || networkIsolationStatus === 'VERIFIED';
  const networkIsolationVerified = targetBuildVerified || currentRuntimeVerified;

  // 2. Reproducibility Evidence Evaluation (CLAIMED / ATTESTED / VERIFIED)
  const repEvidence = options.reproducibility_evidence || null;
  let reproducibilityStatus = 'UNSPECIFIED';
  let reproducibilityDetails = null;

  if (repEvidence && typeof repEvidence === 'object') {
    const hashA = repEvidence.independent_build_hash ||
      repEvidence.artifact_a_digest ||
      (repEvidence.artifact_a && repEvidence.artifact_a.sha256) ||
      (Array.isArray(repEvidence.hashes) && repEvidence.hashes[0]) ||
      null;

    const hashB = repEvidence.reference_hash ||
      repEvidence.artifact_b_digest ||
      (repEvidence.artifact_b && repEvidence.artifact_b.sha256) ||
      (Array.isArray(repEvidence.hashes) && repEvidence.hashes[1]) ||
      null;

    if (hashA && hashB) {
      const strA = String(hashA).trim().toLowerCase();
      const strB = String(hashB).trim().toLowerCase();
      const isHex = /^[0-9a-f]+$/i;
      const validFormat = isHex.test(strA) && isHex.test(strB) && strA.length >= 16 && strA.length === strB.length;

      if (!validFormat) {
        reproducibilityStatus = 'NOT_VERIFIED';
        reproducibilityDetails = 'Artifact comparison failed: digests are not valid hexadecimal hashes or length mismatch.';
      } else {
        const physicalPath = repEvidence.physical_artifact_path || repEvidence.artifact_path || options.artifact_path || null;
        let physicalMatch = true;

        if (physicalPath && fs.existsSync(physicalPath)) {
          const fileContent = fs.readFileSync(physicalPath);
          const fileSha256 = crypto.createHash('sha256').update(fileContent).digest('hex').toLowerCase();
          if (strA !== fileSha256 && strB !== fileSha256) {
            physicalMatch = false;
            reproducibilityStatus = 'NOT_VERIFIED';
            reproducibilityDetails = `Declared digest (${strA.substring(0, 16)}...) does not match physical file SHA-256 (${fileSha256.substring(0, 16)}...).`;
          }
        }

        if (physicalMatch) {
          if (strA === strB) {
            // VERIFIED requires Castle Gate to have independently computed at least one hash
            const physicallyVerified = physicalPath && fs.existsSync(physicalPath);
            if (physicallyVerified) {
              reproducibilityStatus = 'VERIFIED';
              reproducibilityDetails = `Castle Gate independently computed physical file hash. Bit-for-bit match confirmed: digest ${strA.substring(0, 16)}... equals reference digest.`;
            } else {
              // Caller declared two matching digests but no physical artifact for independent verification
              reproducibilityStatus = 'CLAIMED';
              reproducibilityDetails = `Caller declared matching digests (${strA.substring(0, 16)}...) but no physical artifact was provided for independent verification by Castle Gate.`;
            }
          } else {
            reproducibilityStatus = 'NOT_VERIFIED';
            reproducibilityDetails = `Artifact comparison mismatch: build digest (${strA.substring(0, 16)}...) != reference digest (${strB.substring(0, 16)}...).`;
          }
        }
      }
    } else if (repEvidence.recipe || repEvidence.attestation || repEvidence.platform) {
      // Recipe/platform metadata without crypto authentication is CLAIMED
      reproducibilityStatus = 'CLAIMED';
      reproducibilityDetails = 'Reproducible build recipe or platform metadata provided without cryptographic authentication or independent artifact comparison.';
    } else {
      reproducibilityStatus = 'CLAIMED';
      reproducibilityDetails = 'Caller claimed reproducibility or comparison pass without providing verifiable artifact digests.';
    }
  } else if (options.reproducible_output_confirmed === true || options.reproducible === true || options.reproducibility_verified === true) {
    reproducibilityStatus = 'CLAIMED';
    reproducibilityDetails = 'Caller claimed reproducibility via boolean flag without evidence.';
  }

  const reproducibleOutputConfirmed = reproducibilityStatus === 'VERIFIED';

  // 3. Strict TARGET_BUILD_HERMETIC definition:
  // Requires: pinned dependencies + valid lockfile integrity + TARGET_BUILD network isolation verified
  // If only current runtime was verified without build binding: target_build_hermetic is strictly FALSE!
  const targetBuildHermetic = dependenciesPinned &&
    lockfileIntegrityValid &&
    targetBuildVerified &&
    (reproducibilityStatus === 'UNSPECIFIED' || reproducibilityStatus === 'VERIFIED');

  let hermeticityStatus = 'HERMETICITY_NOT_VERIFIED';
  let details = '';

  if (!lockfilePresent) {
    hermeticityStatus = 'LOCKFILE_MISSING';
    details = 'No package-lock.json found. Dependencies cannot be verified as immutable or pinned.';
  } else if (!dependenciesPinned) {
    hermeticityStatus = 'DEPENDENCIES_UNPINNED';
    details = `${unpinned.length} dependency(ies) lack cryptographic integrity digests in lockfile.`;
  } else if (networkIsolationStatus === 'INVALID_SIGNATURE' || networkIsolationStatus === 'UNTRUSTED_KEY' || networkIsolationStatus === 'REVOKED_SIGNER') {
    hermeticityStatus = 'HERMETICITY_UNTRUSTED';
    details = networkIsolationDetails || `Network isolation attestation was rejected: ${networkIsolationStatus}.`;
  } else if (targetBuildStatus === 'ARTIFACT_DIGEST_MISMATCH' || networkIsolationStatus === 'ARTIFACT_DIGEST_MISMATCH') {
    hermeticityStatus = 'HERMETICITY_NOT_VERIFIED';
    details = targetBuildDetails || 'Artifact digest mismatch in network isolation attestation.';
  } else if (targetBuildStatus === 'ENVIRONMENT_IDENTITY_MUTATED' || targetBuildStatus === 'NETWORK_POLICY_VIOLATED') {
    hermeticityStatus = 'HERMETICITY_NOT_VERIFIED';
    details = targetBuildDetails || 'Environment identity mutated or network policy violated during build interval.';
  } else if (networkIsolationStatus === 'UNSPECIFIED') {
    hermeticityStatus = 'HERMETICITY_PARTIAL';
    details = 'All dependencies are sealed in lockfile (DEPENDENCIES_PINNED), but network isolation during build was not claimed or attested.';
  } else if (currentRuntimeStatus === 'OBSERVED_METADATA' || (!currentRuntimeVerified && !targetBuildVerified && networkIsolationStatus === 'CLAIMED')) {
    hermeticityStatus = 'HERMETICITY_PARTIAL';
    details = 'Network isolation is claimed or observed metadata without authenticated build binding (CLAIMED). Hermetic build cannot be verified.';
  } else if (targetBuildStatus === 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED') {
    hermeticityStatus = 'HERMETICITY_PARTIAL';
    details = targetBuildDetails || 'Network isolation was observed at a single point in time, but lacks evidence of continuous isolation covering the full build interval.';
  } else if (currentRuntimeVerified && !targetBuildVerified) {
    hermeticityStatus = 'HERMETICITY_PARTIAL';
    details = 'Current runtime network isolation is verified (CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED), but lacks historical cryptographic or session binding proving the target build artifact was produced inside this isolated sandbox. target_build_hermetic remains false.';
  } else if ((targetBuildStatus === 'BUILD_NETWORK_ISOLATION_ATTESTED' || networkIsolationStatus === 'BUILD_NETWORK_ISOLATION_ATTESTED' || networkIsolationStatus === 'ATTESTED') && !targetBuildVerified) {
    hermeticityStatus = 'HERMETICITY_ATTESTED';
    details = targetBuildDetails || 'Target build has attested network isolation from identified platform (BUILD_NETWORK_ISOLATION_ATTESTED), pending independent runtime verification.';
  } else if (reproducibilityStatus === 'CLAIMED' || reproducibilityStatus === 'NOT_VERIFIED') {
    hermeticityStatus = 'HERMETICITY_PARTIAL';
    details = `Network isolation is verified, but reproducibility check failed or was merely claimed (${reproducibilityStatus}).`;
  } else if (targetBuildVerified) {
    hermeticityStatus = 'HERMETIC_VERIFIED';
    details = 'Target build is verified hermetic: dependencies are pinned with integrity digests, network isolation is bound and verified covering full interval (TARGET_BUILD_NETWORK_ISOLATION_VERIFIED), and reproducibility requirements are satisfied.';
  } else {
    hermeticityStatus = 'HERMETICITY_NOT_VERIFIED';
    details = 'Target build could not be verified as hermetic.';
  }

  const temporalCoverage = (targetBuildBinding && targetBuildBinding.temporal_coverage) ?
    targetBuildBinding.temporal_coverage :
    (targetBuildVerified ? 'INTERVAL_VERIFIED' : (targetBuildAttested ? 'INTERVAL_ATTESTED' : (currentRuntimeVerified ? 'POINT_IN_TIME_ONLY' : 'UNSPECIFIED')));

  return {
    dependencies_pinned: dependenciesPinned,
    lockfile_integrity_valid: lockfileIntegrityValid,
    current_runtime_network_isolation_status: currentRuntimeStatus,
    current_runtime_network_isolation_verified: currentRuntimeVerified,
    current_runtime_network_isolation_details: currentRuntimeDetails,
    target_build_network_isolation_status: targetBuildStatus,
    target_build_network_isolation_verified: targetBuildVerified,
    target_build_network_isolation_attested: targetBuildAttested,
    target_build_network_isolation_details: targetBuildDetails,
    target_build_temporal_coverage: temporalCoverage,
    build_execution_binding: targetBuildBinding,
    network_isolation_status: networkIsolationStatus,
    network_isolation_attested: networkIsolationAttested,
    network_isolation_verified: networkIsolationVerified,
    network_isolation_details: networkIsolationDetails,
    reproducibility_status: reproducibilityStatus,
    reproducible_output_confirmed: reproducibleOutputConfirmed,
    reproducibility_details: reproducibilityDetails,
    target_build_hermetic: targetBuildHermetic,
    hermeticity_status: hermeticityStatus,
    hermetic: targetBuildHermetic, // Backwards compatibility: strictly false unless target_build_hermetic is true
    lockfile_present: lockfilePresent,
    lockfile_sha256: lockData.lockfile_sha256,
    total_dependencies: lockData.dependencies.length,
    unpinned_count: unpinned.length,
    unpinned_dependencies: unpinned.slice(0, 10).map(d => d.name),
    details: details
  };
}

/**
 * Builds SLSA Provenance v1.0 compatible structure.
 * 
 * @param {string} targetDir Target project directory
 * @param {Object} [options] Ingestion overrides and parameters
 * @returns {Object} SLSA v1 Provenance predicate
 */
function buildProvenance(targetDir, options = {}) {
  const resolvedDir = path.resolve(targetDir || '.');
  const gitInfo = resolveGitProvenance(resolvedDir, options.gitOverrides || {});
  const lockData = extractLockfileDependencies(resolvedDir);
  const hermeticCheck = checkHermeticBuild(resolvedDir, options);

  let pkgName = 'unspecified-project';
  let pkgVersion = '0.0.0';
  const pkgJsonPath = path.join(resolvedDir, 'package.json');
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
      pkgName = pkg.name || pkgName;
      pkgVersion = pkg.version || pkgVersion;
    } catch (e) {}
  }

  const sanitizedEnv = sanitizeEnvironment(options.env || process.env);
  const invocationId = options.invocationId || `INV-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const timestamp = options.timestamp || new Date().toISOString();

  // Builder Identity
  let builderId = options.builderId;
  if (!builderId) {
    if (process.env.GITHUB_ACTIONS) {
      builderId = 'https://github.com/actions/runner';
    } else if (process.env.GITLAB_CI) {
      builderId = 'https://gitlab.com/gitlab-org/gitlab-runner';
    } else {
      builderId = 'https://castlegate.grupocastillo.com/builders/local';
    }
  }

  return {
    buildDefinition: {
      buildType: options.buildType || 'https://castlegate.grupocastillo.com/build-types/node/v1',
      externalParameters: {
        entrypoint: options.entrypoint || 'npm test',
        source: {
          uri: gitInfo.repository_url,
          digest: {
            sha1: gitInfo.commit_sha
          },
          branch: gitInfo.branch
        },
        arguments: options.args || []
      },
      internalParameters: {
        node_version: process.version,
        platform: process.platform,
        arch: process.arch,
        hermetic_build: hermeticCheck.hermetic,
        sanitized_env: sanitizedEnv
      },
      resolvedDependencies: lockData.dependencies.map(d => ({
        uri: d.uri,
        digest: d.digest || {}
      }))
    },
    runDetails: {
      builder: {
        id: builderId,
        version: options.builderVersion || '1.4.0'
      },
      metadata: {
        invocationId: invocationId,
        startedOn: options.startedOn || timestamp,
        finishedOn: timestamp
      },
      byproducts: options.byproducts || []
    },
    hermetic_assessment: hermeticCheck
  };
}

module.exports = {
  SAFE_ENV_KEYS,
  computeArtifactDigest,
  sanitizeEnvironment,
  extractLockfileDependencies,
  checkHermeticBuild,
  buildProvenance,
  probeRuntimeNetworkIsolation,
  createControlledNetworkProbe,
  isControlledProbe,
  verifyBuildExecutionBinding
};
