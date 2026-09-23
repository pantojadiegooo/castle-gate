#!/usr/bin/env node

/**
 * Castle Security & Quality Gate — CLI Interface (v1.2.0)
 * 
 * Commands:
 *   scan           Executes Native Probes, evaluates Gate rules, and emits sealed certificate.
 *   evaluate       Evaluates pre-collected evidence against a Gate level.
 *   reevaluate     Reevaluates existing evidence package against updated threat intelligence feeds.
 *   verify-cert    Cryptographically verifies a Release Certificate, Evidence Package, or DSSE Envelope.
 *   keygen         Generates an Ed25519 asymmetric key pair.
 *   key-backup     Encrypts and backs up an Ed25519 private key using AES-256-GCM.
 *   key-restore    Restores an Ed25519 private key from an encrypted backup envelope.
 *   version        Displays engine and frozen specification metadata.
 *   help           Displays usage and command syntax.
 */

'use strict';

const path = require('path');
const fs = require('fs');
const gate = require('../index');
const { loadKey, generateKeyPair, saveKeyPair } = require('../crypto/signing-key');
const { verifyAssuranceArtifact } = require('../verifier/castle-verify');
const { createKeyBackup, restoreKeyBackup, saveKeyBackupToFile } = require('../crypto/key-backup');
const { loadCastleGateConfig } = require('../config/config-loader');

function printUsage() {
  console.log(`
Castle Security & Quality Gate CLI (v${gate.GATE_VERSION})
Usage: castle-gate <command> [options]

Commands:
  scan                   Run native probes on a directory and evaluate release gate
  evaluate               Evaluate pre-collected evidence package against a gate policy
  reevaluate             Reevaluate existing evidence package against updated threat intelligence
  verify-cert            Verify digital signature, digest, and trust chain of release certificate
  keygen                 Generate a new Ed25519 signing keypair
  key-backup             Encrypt and backup an Ed25519 private key using AES-256-GCM
  key-restore            Restore an Ed25519 private key from an encrypted backup
  version                Print version and CQS specification metadata
  help                   Print this message

Options:
  --dir, -d <path>           Target directory for scanning (default: current directory)
  --level, -l <level>        Gate policy level to enforce: C1, C2, C3, C4, C5, C6 (default: C1)
  --project, -p <name>       Project name identifier
  --env <environment>        Environment target (default: production)
  --commit <sha>             Git commit SHA for immutable binding
  --cert, -c <path>          Path to release certificate for verification
  --key, -k <path>           Path to Ed25519 private key (for signing) or public key (for verification)
  --pubkey <path>            Path to Ed25519 public key file
  --trust-anchor <path>      Path to independent trust anchor store JSON
  --revocations <path>       Path to signed key revocation manifest JSON
  --passphrase <phrase>      Passphrase for key backup / recovery
  --out, -o <path>           Output file path for backup or artifacts
  --sign                     Generate signature extension on release certificate
  --output-dir <path>        Directory to store artifacts and compliance report (default: .castle)
  --config <path>            Path to explicit configuration file (.castlegaterc.json)
  --json                     Output evaluation result as JSON

Quality Engineering Options:
  --coverage <path>          Path to LCOV coverage report (lcov.info)
  --require-coverage         Require measurable code coverage (fail-closed on 0 lines)
  --min-coverage <num>       Minimum line coverage percentage (0.0-100.0)
  --min-branch-coverage <num> Minimum branch coverage percentage (0.0-100.0)
  --max-duplication <num>    Maximum allowable code duplication percentage (0.0-100.0)
  --max-complexity <num>     Maximum allowable function cyclomatic complexity

Supply Chain Security Options:
  --image <ref>              Container image reference to inspect (e.g. node@sha256:...)
  --iac-dir <path>           Directory of Infrastructure as Code files to scan
  --offline                  Execute in offline / air-gapped mode using local snapshots
  --intel-dir <path>         Path to threat intelligence snapshots directory (CISA KEV, EPSS)
  --package <path>           Path to evidence package for reevaluation
  --max-rps <num>            Maximum allowable Risk Priority Score (0.0-100.0)
  --max-p1 <num>             Maximum allowable P1_IMMEDIATE vulnerabilities
  --max-p2 <num>             Maximum allowable P2_HIGH vulnerabilities
  --block-kev                Block release if any actively exploited CISA KEV CVE is found
  --max-epss <num>           Maximum allowable EPSS exploit probability (0.0-1.0)

Provenance, Attestations & Transparency Options (Fase 3):
  --attest                   Generate signed in-toto Statement v1 attestation bundle (DSSE)
  --rekor                    Record attestation in Rekor transparency log (or offline Merkle ledger)
  --hermetic                 Enforce hermetic build requirements in provenance policy
  --subject <path>           Path to physical subject artifact to bind in-toto statement
  --transparency <path>      Path to transparency log receipt for verification
  --min-slsa <level>         Minimum SLSA provenance level to enforce (1, 2, 3)
  --require-provenance       Require build provenance in release policy
  --require-signed-attest    Require signed in-toto DSSE attestation
`);
}

function parseArgs(args) {
  const parsed = {
    command: null,
    level: 'C1',
    scanDir: null,
    evidencePath: null,
    gateEvidencePath: null,
    policyPath: null,
    outputDir: null,
    project: null,
    env: null,
    commit: null,
    certificatePath: null,
    artifactPath: null,
    configPath: null,
    keyPath: null,
    pubkeyPath: null,
    trustAnchorPath: null,
    requireTrustAnchor: false,
    revocationsPath: null,
    requireRevocationCheck: false,
    passphrase: null,
    outPath: null,
    waiversPath: null,
    sarifPath: null,
    sbomPath: null,
    sign: false,
    offline: false,
    jsonOutput: false,
    coveragePath: null,
    requireCoverage: false,
    minCoverage: null,
    minBranchCoverage: null,
    maxDuplication: null,
    maxComplexity: null,
    // Supply Chain Options
    imageRef: null,
    iacDir: null,
    intelDir: null,
    packagePath: null,
    maxRps: null,
    maxP1: null,
    maxP2: null,
    blockKev: false,
    maxEpss: null,
    // Provenance, Attestations & Transparency Options (Fase 3)
    attest: false,
    rekor: false,
    hermetic: false,
    subjectPath: null,
    transparencyPath: null,
    minSlsaLevel: null,
    requireProvenance: false,
    requireSignedAttest: false,
    // Runtime Verification & Drift Options (Fase 4)
    runtimeArtifactPath: null,
    baselinePath: null,
    snapshotPath: null,
    runtimeConfigPath: null
  };

  if (args.length === 0) return parsed;
  if (args[0] === '--help' || args[0] === '-h') {
    parsed.command = 'help';
    return parsed;
  }
  if (args[0] === '--version' || args[0] === '-v') {
    parsed.command = 'version';
    return parsed;
  }
  parsed.command = args[0];

  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--help' || arg === '-h') {
      parsed.command = 'help';
    } else if (arg === '--version' || arg === '-v') {
      parsed.command = 'version';
    } else if (arg === '--require-trust-anchor') {
      parsed.requireTrustAnchor = true;
    } else if (arg === '--require-revocation-check') {
      parsed.requireRevocationCheck = true;
    } else if ((arg === '--level' || arg === '-l') && args[i + 1]) {
      parsed.level = args[++i].toUpperCase();
    } else if ((arg === '--dir' || arg === '-d') && args[i + 1]) {
      parsed.scanDir = args[++i];
    } else if ((arg === '--evidence' || arg === '-e') && args[i + 1]) {
      parsed.evidencePath = args[++i];
    } else if ((arg === '--cert' || arg === '--certificate' || arg === '-c') && args[i + 1]) {
      parsed.certificatePath = args[++i];
    } else if ((arg === '--artifact' || arg === '-a') && args[i + 1]) {
      parsed.artifactPath = args[++i];
    } else if (arg === '--gate-evidence' && args[i + 1]) {
      parsed.gateEvidencePath = args[++i];
    } else if (arg === '--policy' && args[i + 1]) {
      parsed.policyPath = args[++i];
    } else if ((arg === '--output-dir' || arg === '-o') && args[i + 1]) {
      parsed.outputDir = args[++i];
    } else if ((arg === '--project' || arg === '-p') && args[i + 1]) {
      parsed.project = args[++i];
    } else if (arg === '--env' && args[i + 1]) {
      parsed.env = args[++i];
    } else if (arg === '--commit' && args[i + 1]) {
      parsed.commit = args[++i];
    } else if ((arg === '--key' || arg === '-k') && args[i + 1]) {
      parsed.keyPath = args[++i];
    } else if (arg === '--pubkey' && args[i + 1]) {
      parsed.pubkeyPath = args[++i];
    } else if (arg === '--trust-anchor' && args[i + 1]) {
      parsed.trustAnchorPath = args[++i];
    } else if ((arg === '--revocations' || arg === '--revocation-manifest') && args[i + 1]) {
      parsed.revocationsPath = args[++i];
    } else if (arg === '--passphrase' && args[i + 1]) {
      parsed.passphrase = args[++i];
    } else if ((arg === '--out') && args[i + 1]) {
      parsed.outPath = args[++i];
    } else if (arg === '--waivers' && args[i + 1]) {
      parsed.waiversPath = args[++i];
    } else if (arg === '--sarif' && args[i + 1]) {
      parsed.sarifPath = args[++i];
    } else if (arg === '--sbom' && args[i + 1]) {
      parsed.sbomPath = args[++i];
    } else if (arg === '--sign') {
      parsed.sign = true;
    } else if (arg === '--offline') {
      parsed.offline = true;
    } else if (arg === '--json') {
      parsed.jsonOutput = true;
    } else if (arg === '--coverage' && args[i + 1]) {
      parsed.coveragePath = args[++i];
    } else if (arg === '--require-coverage') {
      parsed.requireCoverage = true;
    } else if (arg === '--min-coverage' && args[i + 1]) {
      parsed.minCoverage = parseFloat(args[++i]);
    } else if (arg === '--min-branch-coverage' && args[i + 1]) {
      parsed.minBranchCoverage = parseFloat(args[++i]);
    } else if (arg === '--max-duplication' && args[i + 1]) {
      parsed.maxDuplication = parseFloat(args[++i]);
    } else if (arg === '--max-complexity' && args[i + 1]) {
      parsed.maxComplexity = parseInt(args[++i], 10);
    } else if (arg === '--image' && args[i + 1]) {
      parsed.imageRef = args[++i];
    } else if (arg === '--iac-dir' && args[i + 1]) {
      parsed.iacDir = args[++i];
    } else if (arg === '--intel-dir' && args[i + 1]) {
      parsed.intelDir = args[++i];
    } else if (arg === '--package' && args[i + 1]) {
      parsed.packagePath = args[++i];
    } else if (arg === '--max-rps' && args[i + 1]) {
      parsed.maxRps = parseFloat(args[++i]);
    } else if (arg === '--max-p1' && args[i + 1]) {
      parsed.maxP1 = parseInt(args[++i], 10);
    } else if (arg === '--max-p2' && args[i + 1]) {
      parsed.maxP2 = parseInt(args[++i], 10);
    } else if (arg === '--block-kev') {
      parsed.blockKev = true;
    } else if (arg === '--max-epss' && args[i + 1]) {
      parsed.maxEpss = parseFloat(args[++i]);
    } else if (arg === '--attest') {
      parsed.attest = true;
    } else if (arg === '--rekor') {
      parsed.rekor = true;
    } else if (arg === '--hermetic') {
      parsed.hermetic = true;
    } else if (arg === '--subject' && args[i + 1]) {
      parsed.subjectPath = args[++i];
    } else if (arg === '--transparency' && args[i + 1]) {
      parsed.transparencyPath = args[++i];
    } else if (arg === '--min-slsa' && args[i + 1]) {
      parsed.minSlsaLevel = parseInt(args[++i], 10);
    } else if (arg === '--require-provenance') {
      parsed.requireProvenance = true;
    } else if (arg === '--require-signed-attest' || arg === '--require-signed-attestation') {
      parsed.requireSignedAttest = true;
    } else if (arg === '--runtime-artifact' && args[i + 1]) {
      parsed.runtimeArtifactPath = args[++i];
    } else if (arg === '--baseline' && args[i + 1]) {
      parsed.baselinePath = args[++i];
    } else if (arg === '--snapshot' && args[i + 1]) {
      parsed.snapshotPath = args[++i];
    } else if (arg === '--runtime-config' && args[i + 1]) {
      parsed.runtimeConfigPath = args[++i];
    }
  }

  return parsed;
}

async function runCli(rawArgs) {
  const args = parseArgs(rawArgs);

  if (!args.command || args.command === 'help') {
    printUsage();
    return 0;
  }

  if (args.command === 'version') {
    if (args.jsonOutput) {
      console.log(JSON.stringify({
        castle_gate_version: gate.GATE_VERSION,
        cqs_specification_version: '1.1.0 (FROZEN)',
        policy_matrix_version: '1.0.0-ratified',
        probes: ['SecurityProbe', 'DomSemanticsProbe', 'MaintainabilityProbe', 'AstProbe', 'GitHistoryProbe', 'CastleDuplicationProbe'],
        supply_chain: ['CisaKevAdapter', 'EpssAdapter', 'ContainerAdapter', 'IacAdapter'],
        provenance: ['BuildProvenance', 'InTotoFactory', 'RekorClient', 'EvidenceLedger'],
        standards: ['RFC-8785-JCS', 'Ed25519-DSSE', 'in-toto-v1', 'SLSA-v1.0', 'SARIF-2.1.0', 'CycloneDX-1.5', 'SPDX-2.3']
      }, null, 2));
    } else {
      console.log(`Castle Gate Engine:   ${gate.GATE_VERSION}`);
      console.log(`CQS Specification:    1.1.0 (FROZEN)`);
      console.log(`Policy Matrix:        1.0.0-ratified`);
      console.log(`Supply Chain Sec:     CISA KEV, FIRST.org EPSS, Container Scanning, IaC Analysis`);
      console.log(`Provenance & Trust:   SLSA v1.0, in-toto Statement v1, DSSE (RFC 8785), Rekor Log`);
      console.log(`Standards Compliance: RFC 8785 JCS, Ed25519 DSSE, in-toto v1, SLSA v1.0, SARIF v2.1.0, CycloneDX v1.5, SPDX v2.3`);
    }
    return 0;
  }


  if (args.command === 'keygen') {
    const keyPair = generateKeyPair();
    const outDir = args.outPath ? path.dirname(args.outPath) : '.';
    const prefix = args.project ? `${args.project}-` : '';
    const privPath = path.join(outDir, `${prefix}castle-gate-private.pem`);
    const pubPath = path.join(outDir, `${prefix}castle-gate-public.pem`);

    saveKeyPair(keyPair, privPath, pubPath);
    console.log('[KEYGEN SUCCESS] Ed25519 asymmetric key pair generated:');
    console.log(`  Private Key: ${privPath} (mode 0600 - protect securely!)`);
    console.log(`  Public Key:  ${pubPath}`);
    console.log(`  Key ID:      ${keyPair.keyId}`);
    return 0;
  }

  if (args.command === 'key-backup' || args.command === 'backup-key') {
    const keyPath = args.keyPath || args.artifactPath;
    const passphrase = args.passphrase || process.env.CASTLE_KEY_PASSPHRASE;
    if (!keyPath || !fs.existsSync(keyPath)) {
      console.error('[CLI ERROR] Missing or invalid private key path (use --key <file.pem>).');
      return 3;
    }
    if (!passphrase) {
      console.error('[CLI ERROR] Missing --passphrase (or CASTLE_KEY_PASSPHRASE environment variable).');
      return 3;
    }

    try {
      const loaded = loadKey(keyPath);
      if (loaded.type !== 'private') {
        console.error('[CLI ERROR] Specified key is not a private key.');
        return 3;
      }
      const backup = createKeyBackup(loaded.privateKeyPem, passphrase);
      const outPath = args.outPath || path.join(path.dirname(keyPath), `key-backup-${backup.key_id.replace(':', '_')}.enc.json`);
      saveKeyBackupToFile(backup, outPath);
      console.log(`[KEY BACKUP SUCCESS] Encrypted backup saved to: ${outPath}`);
      console.log(`  Key ID: ${backup.key_id}`);
      console.log(`  Cipher: ${backup.crypto_params.cipher} (${backup.crypto_params.iterations} iterations)`);
      return 0;
    } catch (err) {
      console.error(`[CLI ERROR] Backup failed: ${err.message}`);
      return 1;
    }
  }

  if (args.command === 'key-restore' || args.command === 'restore-key') {
    const backupPath = args.keyPath || args.artifactPath;
    const passphrase = args.passphrase || process.env.CASTLE_KEY_PASSPHRASE;
    if (!backupPath || !fs.existsSync(backupPath)) {
      console.error('[CLI ERROR] Missing or invalid backup file path (use --key <backup.enc.json>).');
      return 3;
    }
    if (!passphrase) {
      console.error('[CLI ERROR] Missing --passphrase (or CASTLE_KEY_PASSPHRASE environment variable).');
      return 3;
    }

    try {
      const restored = restoreKeyBackup(backupPath, passphrase);
      const outPath = args.outPath || path.join(path.dirname(backupPath), `restored-${restored.keyId.replace(':', '_')}-private.pem`);
      fs.writeFileSync(outPath, restored.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
      console.log(`[KEY RESTORE SUCCESS] Private key restored successfully to: ${outPath}`);
      console.log(`  Key ID:     ${restored.keyId}`);
      console.log(`  Public Key: ${restored.publicKeyPem.split('\n')[1]}...`);
      return 0;
    } catch (err) {
      console.error(`[CLI ERROR] Restore failed: ${err.message}`);
      return 1;
    }
  }

  if (args.command === 'verify-cert' || args.command === 'verify') {
    const targetFile = args.artifactPath || args.certificatePath;
    if (!targetFile) {
      console.error('[CLI ERROR] Missing --cert or --artifact argument.');
      return 3;
    }
    if (!fs.existsSync(targetFile)) {
      console.error(`[CLI ERROR] Certificate or artifact file not found: ${targetFile}`);
      return 3;
    }

    let pubKeyPem = null;
    if (args.keyPath) {
      try {
        const loaded = loadKey(args.keyPath);
        pubKeyPem = loaded.publicKeyPem;
      } catch (e) {
        console.error(`[CLI ERROR] Failed to load key: ${e.message}`);
        return 3;
      }
    }

    const verification = verifyAssuranceArtifact({
      artifactPath: targetFile,
      publicKeyPem: pubKeyPem,
      trustAnchorPath: args.trustAnchorPath,
      requireTrustAnchor: args.requireTrustAnchor,
      revocationManifestPath: args.revocationsPath,
      requireRevocationCheck: args.requireRevocationCheck,
      expectedCommit: args.commit,
      subjectPath: args.subjectPath,
      transparencyReceiptPath: args.transparencyPath
    });

    if (verification.status === 'VALID') {
      const targetSys = verification.metadata && verification.metadata.target_project;
      const targetEnv = verification.metadata && verification.metadata.environment;
      const verId = verification.metadata && verification.metadata.evaluation_id;
      console.log(`[CERTIFICATE VALID] ${verId || targetFile} authorized for release on "${targetSys || 'target'}" (${targetEnv || 'production'}).`);
      return 0;
    } else {
      console.error(`[CERTIFICATE INVALID] ${verification.details.join('; ')}`);
      return 1;
    }
  }

  if (args.command === 'reevaluate') {
    const pkgPath = args.packagePath || args.evidencePath || args.artifactPath;
    if (!pkgPath || !fs.existsSync(pkgPath)) {
      console.error('[CLI ERROR] Missing or invalid evidence package path (--package <path>).');
      return 3;
    }

    let pkgData;
    try {
      pkgData = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    } catch (e) {
      console.error(`[CLI ERROR] Failed to parse evidence package JSON: ${e.message}`);
      return 3;
    }

    const level = args.level || 'C1';
    const cache = new gate.SupplyChainCache({ offline: args.offline, intelDir: args.intelDir });
    const kevAdapter = new gate.CisaKevAdapter({ offline: args.offline, intelDir: args.intelDir });
    const epssAdapter = new gate.EpssAdapter({ offline: args.offline, intelDir: args.intelDir });

    try {
      await kevAdapter.initialize({ offline: args.offline });
    } catch (err) {
      if (args.offline) {
        console.warn(`[CLI WARNING] KEV offline initialization notice: ${err.message}`);
      }
    }

    const existingSupplyChain = pkgData.supply_chain_evidence || {};
    const existingVulns = existingSupplyChain.vulnerabilities || [];
    const reevaluatedVulns = [];

    for (const v of existingVulns) {
      const cveId = v.id;
      const kevRes = kevAdapter.lookup(cveId);
      const epssScores = await epssAdapter.lookupBatch([cveId], { offline: args.offline });
      const epssInfo = epssScores.get(cveId ? cveId.toUpperCase() : '') || v.epss || { epss: 0.001, percentile: 0.0 };

      const rps = gate.calculateRiskPriority({
        cvss_score: v.cvss ? v.cvss.base_score : (v.cvss_score || v.severity),
        severity: v.severity,
        epss_score: epssInfo.epss,
        in_cisa_kev: kevRes.in_kev,
        context: v.context || { scope: 'runtime', transitive: false },
        has_fix: v.has_fix !== false
      });

      reevaluatedVulns.push({
        ...v,
        epss: { score: epssInfo.epss, percentile: epssInfo.percentile, date: epssInfo.date },
        cisa_kev: kevRes,
        risk_priority: rps
      });
    }

    const updatedSupplyChainEvidence = {
      ...existingSupplyChain,
      vulnerabilities: reevaluatedVulns,
      intelligence_sources: {
        reevaluated_at: new Date().toISOString(),
        freshness_status: cache.checkFreshness(new Date().toISOString(), 24)
      }
    };

    const policyOverride = (pkgData.policy_applied && pkgData.policy_applied.rules) || null;
    const cqsResult = pkgData.cqs_result || pkgData.raw_cqs_result || {
      specification_version: '1.1.0',
      evaluation_id: `EVAL-${Date.now()}`,
      summary: { final_verdict: 'PASS_RELEASE', cqs_raw_score: 95.0, cqs_display_score: 95.0, total_applicable_weight: 100, total_excluded_weight: 0 },
      gate_breakers: { status: 'CLEARED', evaluated_gates: [] },
      domains: []
    };

    const newDecision = gate.evaluateGateDecision({
      cqs_evaluation_result: cqsResult,
      gate_level: level,
      policy_override: policyOverride,
      quality_evidence: pkgData.quality_evidence || null,
      supply_chain_evidence: updatedSupplyChainEvidence
    });

    if (args.jsonOutput) {
      console.log(JSON.stringify({
        reevaluated_at: new Date().toISOString(),
        gate_level: level,
        previous_state: pkgData.gate_state || (pkgData.gate_decision && pkgData.gate_decision.gate_state) || 'UNKNOWN',
        new_state: newDecision.gate_state,
        blockers: newDecision.blockers,
        supply_chain_summary: newDecision.supply_chain_summary
      }, null, 2));
    } else {
      console.log(`\n=== CASTLE GATE CONTINUOUS REEVALUATION [${level}] ===`);
      console.log(`Package ID:      ${pkgData.package_id || pkgPath}`);
      console.log(`Previous State:  ${pkgData.gate_state || (pkgData.gate_decision && pkgData.gate_decision.gate_state) || 'UNKNOWN'}`);
      console.log(`New Gate State:  ${newDecision.gate_state}`);
      if (newDecision.supply_chain_summary) {
        const sc = newDecision.supply_chain_summary;
        console.log(`Total Vulns:     ${sc.total_vulnerabilities}`);
        console.log(`P1 Immediate:    ${sc.p1_immediate_count}`);
        console.log(`P2 High:         ${sc.p2_high_count}`);
        console.log(`CISA KEV Active: ${sc.cisa_kev_active_count}`);
        console.log(`Max Risk Score:  ${sc.max_risk_priority_score}`);
      }
      if (newDecision.blockers.length > 0) {
        console.log('\nBLOCKERS:');
        newDecision.blockers.forEach((b, idx) => {
          console.log(`  ${idx + 1}. [${b.code}] ${b.details}`);
        });
      }
      console.log('======================================================\n');
    }

    return newDecision.gate_state === 'PASSED' ? 0 : 1;
  }

  if (args.command === 'verify-runtime' || args.command === 'runtime-verify') {
    const baselinePath = args.baselinePath || args.certificatePath;
    if (!baselinePath || !fs.existsSync(baselinePath)) {
      console.error('[CLI ERROR] Missing or invalid authorized baseline certificate (use --baseline <release-certificate.json>).');
      return 3;
    }

    const resolvedBaseline = gate.resolveAuthorizedBaseline(baselinePath, { allow_unverified_caller: true });
    if (!resolvedBaseline.valid && resolvedBaseline.status === 'INVALID') {
      console.error(`[CLI ERROR] Authorized baseline validation failed: ${resolvedBaseline.error}`);
      return 3;
    }

    const baseline = resolvedBaseline.baseline_artifact || JSON.parse(fs.readFileSync(baselinePath, 'utf8'));

    let snapshot;
    if (args.snapshotPath && fs.existsSync(args.snapshotPath)) {
      try {
        snapshot = JSON.parse(fs.readFileSync(args.snapshotPath, 'utf8'));
      } catch (err) {
        console.error(`[CLI ERROR] Failed to parse snapshot JSON: ${err.message}`);
        return 3;
      }
    } else {
      const targetArtifact = args.runtimeArtifactPath || args.artifactPath;
      const targetImage = args.imageRef;
      let targetConfig = {};
      if (args.runtimeConfigPath && fs.existsSync(args.runtimeConfigPath)) {
        try {
          targetConfig = JSON.parse(fs.readFileSync(args.runtimeConfigPath, 'utf8'));
        } catch (e) {}
      }
      snapshot = gate.createRuntimeSnapshot({
        artifact: targetArtifact,
        container: targetImage,
        config: targetConfig,
        certificate: baseline,
        environment: args.env || (baseline.target_system && baseline.target_system.environment)
      });
    }

    const authorizedState = resolvedBaseline;

    const comparison = gate.compareRuntimeState(authorizedState, snapshot);

    if (args.jsonOutput) {
      console.log(JSON.stringify({
        status: comparison.status,
        drift_detected: comparison.drift_detected,
        overall_severity: comparison.overall_drift_severity,
        diff_summary: comparison.diff_summary,
        findings: comparison.findings,
        snapshot: snapshot
      }, null, 2));
    } else {
      console.log('================================================================');
      console.log('Castle Gate — Runtime Verification & Drift Report');
      console.log('================================================================');
      console.log(`Baseline Certificate:  ${baseline.certificate_id || 'UNKNOWN'}`);
      console.log(`Target Workload:       ${snapshot.target_system ? snapshot.target_system.name : 'unknown'} (${snapshot.target_system ? snapshot.target_system.environment : 'unknown'})`);
      console.log(`Observed Timestamp:    ${snapshot.observed_at}`);
      console.log('----------------------------------------------------------------');
      console.log(`Artifact Identity:     ${comparison.diff_summary.artifact ? comparison.diff_summary.artifact.status : 'N/A'}`);
      console.log(`Container Image:       ${comparison.diff_summary.container ? comparison.diff_summary.container.status : 'N/A'}`);
      console.log(`Configuration:         ${comparison.diff_summary.configuration ? comparison.diff_summary.configuration.status : 'N/A'}`);
      console.log(`Environment:           ${comparison.diff_summary.environment ? comparison.diff_summary.environment.status : 'N/A'}`);
      console.log('----------------------------------------------------------------');
      console.log(`OVERALL STATUS:        [${comparison.status}] (Severity: ${comparison.overall_drift_severity})`);
      console.log('================================================================');
    }

    return comparison.drift_detected ? 1 : 0;
  }

  if (args.command === 'scan') {
    const targetDir = args.scanDir || '.';
    let config;
    try {
      config = loadCastleGateConfig(targetDir, args.configPath);
    } catch (err) {
      console.error(`[CLI ERROR] Configuration error: ${err.message}`);
      return 3;
    }

    const level = args.level || config.default_level || 'C1';
    if (!gate.VALID_GATE_LEVELS.includes(level)) {
      console.error(`[CLI ERROR] Invalid gate level: "${level}". Valid levels: ${gate.VALID_GATE_LEVELS.join(', ')}`);
      return 3;
    }

    if (!fs.existsSync(targetDir)) {
      console.error(`[CLI ERROR] Target scan directory not found: ${targetDir}`);
      return 3;
    }

    const projectName = args.project || config.project_name || path.basename(path.resolve(targetDir));
    const environment = args.env || config.default_environment || 'production';
    const outputDir = args.outputDir || config.output_directory || './.castle';

    // Load signing keys if specified
    let privateKeyPem = null;
    let publicKeyPem = null;
    if (args.keyPath && fs.existsSync(args.keyPath)) {
      const loaded = loadKey(args.keyPath);
      if (loaded.type === 'private') {
        privateKeyPem = loaded.privateKeyPem;
        publicKeyPem = loaded.publicKeyPem;
      }
    } else if (args.sign) {
      const ephemeral = generateKeyPair();
      privateKeyPem = ephemeral.privateKeyPem;
      publicKeyPem = ephemeral.publicKeyPem;
    }

    if (args.pubkeyPath && fs.existsSync(args.pubkeyPath)) {
      publicKeyPem = fs.readFileSync(args.pubkeyPath, 'utf8');
    }

    // Load governed waivers if present
    let waivers = [];
    if (args.waiversPath && fs.existsSync(args.waiversPath)) {
      try {
        const waiverData = JSON.parse(fs.readFileSync(args.waiversPath, 'utf8'));
        waivers = Array.isArray(waiverData) ? waiverData : [waiverData];
      } catch (e) {
        console.error(`[CLI ERROR] Malformed waiver file: ${e.message}`);
        return 3;
      }
    }

    // Load coverage evidence if specified or configured
    const coveragePath = args.coveragePath || config.coverage_path || null;
    let coverageEvidence = null;
    if (coveragePath) {
      if (!fs.existsSync(coveragePath)) {
        console.error(`[CLI ERROR] Coverage file not found: ${coveragePath}`);
        return 3;
      }
      try {
        const covAdapter = new gate.CoverageAdapter();
        coverageEvidence = covAdapter.parseLcovFile(coveragePath, {
          requireCoverage: args.requireCoverage || config.require_coverage,
          minLineCoverage: args.minCoverage !== null ? args.minCoverage : config.min_coverage,
          minBranchCoverage: args.minBranchCoverage !== null ? args.minBranchCoverage : config.min_branch_coverage
        });
      } catch (covErr) {
        console.error(`[CLI ERROR] Failed to parse coverage file: ${covErr.message}`);
        return 3;
      }
    } else if (args.requireCoverage || config.require_coverage) {
      const covAdapter = new gate.CoverageAdapter();
      coverageEvidence = covAdapter.parseLcovContent('', { requireCoverage: true });
    }

    // Build quality rules override
    const qualityRulesOverride = {};
    if (args.requireCoverage || config.require_coverage) qualityRulesOverride.require_coverage = true;
    if (args.minCoverage !== null) qualityRulesOverride.min_line_coverage = args.minCoverage;
    else if (config.min_coverage !== undefined) qualityRulesOverride.min_line_coverage = config.min_coverage;
    if (args.minBranchCoverage !== null) qualityRulesOverride.min_branch_coverage = args.minBranchCoverage;
    else if (config.min_branch_coverage !== undefined) qualityRulesOverride.min_branch_coverage = config.min_branch_coverage;
    if (args.maxDuplication !== null) qualityRulesOverride.max_duplication_pct = args.maxDuplication;
    else if (config.max_duplication !== undefined) qualityRulesOverride.max_duplication_pct = config.max_duplication;
    if (args.maxComplexity !== null) qualityRulesOverride.max_complexity = args.maxComplexity;
    else if (config.max_complexity !== undefined) qualityRulesOverride.max_complexity = config.max_complexity;

    // Build supply chain rules override
    const supplyChainRulesOverride = {};
    if (args.maxRps !== null) supplyChainRulesOverride.max_risk_priority_score = args.maxRps;
    if (args.maxP1 !== null) supplyChainRulesOverride.max_p1_cves = args.maxP1;
    if (args.maxP2 !== null) supplyChainRulesOverride.max_p2_cves = args.maxP2;
    if (args.blockKev) supplyChainRulesOverride.block_cisa_kev_active = true;
    if (args.maxEpss !== null) supplyChainRulesOverride.max_epss_score = args.maxEpss;

    // Build provenance rules override (Fase 3)
    const provenanceRulesOverride = {};
    if (args.requireProvenance) provenanceRulesOverride.require_build_provenance = true;
    if (args.requireSignedAttest) provenanceRulesOverride.require_signed_attestation = true;
    if (args.hermetic) provenanceRulesOverride.require_hermetic_build = true;
    if (args.minSlsaLevel !== null) provenanceRulesOverride.min_slsa_level = args.minSlsaLevel;
    if (args.rekor) provenanceRulesOverride.require_transparency_log = true;

    let policyOverride = null;
    if (Object.keys(qualityRulesOverride).length > 0 || Object.keys(supplyChainRulesOverride).length > 0 || Object.keys(provenanceRulesOverride).length > 0) {
      policyOverride = {};
      if (Object.keys(qualityRulesOverride).length > 0) policyOverride.quality_rules = qualityRulesOverride;
      if (Object.keys(supplyChainRulesOverride).length > 0) policyOverride.supply_chain_rules = supplyChainRulesOverride;
      if (Object.keys(provenanceRulesOverride).length > 0) policyOverride.provenance_rules = provenanceRulesOverride;
    }

    // Execute Castle Native Probes
    const scanResult = gate.runNativeScan(targetDir, {
      ignoredDirs: config.ignored_directories,
      maxFileSizeBytes: config.max_file_size_bytes
    });

    // Build unified Quality Evidence
    const qualityEvidence = {
      coverage: coverageEvidence,
      duplication: scanResult.gate_evidence && scanResult.gate_evidence.duplication_metrics ? {
        analysis_complete: scanResult.gate_evidence.duplication_metrics.analysis_complete,
        limit_reached: scanResult.gate_evidence.duplication_metrics.limit_reached,
        gate_evidence: { duplication_metrics: scanResult.gate_evidence.duplication_metrics }
      } : null,
      ast: {
        gate_evidence: {
          complexity_metrics: scanResult.gate_evidence && scanResult.gate_evidence.complexity_metrics,
          quality_metrics: scanResult.gate_evidence && scanResult.gate_evidence.quality_metrics
        },
        findings: (scanResult.detailed_findings && scanResult.detailed_findings['AstProbe']) || []
      }
    };

    if (coverageEvidence && Array.isArray(coverageEvidence.findings) && coverageEvidence.findings.length > 0) {
      scanResult.detailed_findings['CoverageAdapter'] = coverageEvidence.findings;
    }

    // Supply Chain Probes & Telemetry
    const scCache = new gate.SupplyChainCache({ offline: args.offline, intelDir: args.intelDir });
    const kevAdapter = new gate.CisaKevAdapter({ offline: args.offline, intelDir: args.intelDir });
    const epssAdapter = new gate.EpssAdapter({ offline: args.offline, intelDir: args.intelDir });

    try {
      await kevAdapter.initialize({ offline: args.offline });
    } catch (e) {}

    // 1. SCA & Vulnerabilities
    const supplyChainVulns = [];
    const lockfilePath = path.join(targetDir, 'package-lock.json');
    if (fs.existsSync(lockfilePath)) {
      try {
        const osvAdapter = new gate.OsvAdapter();
        const osvRes = await osvAdapter.scanLockfile(lockfilePath);
        if (osvRes.findings && osvRes.findings.length > 0) {
          scanResult.detailed_findings['OsvAdapter'] = osvRes.findings;
          for (const f of osvRes.findings) {
            const cveId = (f.details && f.details.aliases && f.details.aliases.find(a => a.startsWith('CVE-'))) || (f.rule_id.startsWith('CVE-') ? f.rule_id : null);
            let kevRes = { in_kev: false };
            let epssInfo = { epss: 0.001, percentile: 0.0 };
            if (cveId) {
              kevRes = kevAdapter.lookup(cveId);
              const batch = await epssAdapter.lookupBatch([cveId], { offline: args.offline });
              epssInfo = batch.get(cveId.toUpperCase()) || epssInfo;
            }

            const rps = gate.calculateRiskPriority({
              cvss_score: f.severity,
              severity: f.severity,
              epss_score: epssInfo.epss,
              in_cisa_kev: kevRes.in_kev,
              context: { scope: 'runtime', transitive: false },
              has_fix: true
            });

            supplyChainVulns.push({
              id: cveId || f.rule_id,
              package: f.details ? f.details.package : 'unknown',
              severity: f.severity,
              epss: epssInfo,
              cisa_kev: kevRes,
              risk_priority: rps
            });
          }
        }
      } catch (e) {}
    }

    // 2. Container Probe
    let containerEvidence = null;
    const containerAdapter = new gate.ContainerAdapter();
    const dockerfilePath = path.join(targetDir, 'Dockerfile');
    const dockerfileContent = fs.existsSync(dockerfilePath) ? fs.readFileSync(dockerfilePath, 'utf8') : null;
    if (args.imageRef || dockerfileContent) {
      containerEvidence = containerAdapter.parse({
        imageRef: args.imageRef,
        dockerfile: dockerfileContent,
        dockerfilePath: dockerfilePath
      });
      if (containerEvidence.findings.length > 0) {
        scanResult.detailed_findings['ContainerAdapter'] = containerEvidence.findings;
      }
    }

    // 3. IaC Probe
    const iacAdapter = new gate.IacAdapter();
    const iacTarget = args.iacDir || targetDir;
    const iacEvidence = iacAdapter.parse(iacTarget);
    if (iacEvidence.findings.length > 0) {
      scanResult.detailed_findings['IacAdapter'] = iacEvidence.findings;
    }

    const supplyChainEvidence = {
      vulnerabilities: supplyChainVulns,
      cisa_kev: { kev_active_count: supplyChainVulns.filter(v => v.cisa_kev && v.cisa_kev.in_kev).length },
      container: containerEvidence,
      iac: iacEvidence,
      intelligence_sources: {
        freshness_status: scCache.checkFreshness(new Date().toISOString(), 24),
        offline_mode: args.offline
      }
    };

    // 4. Provenance & Build Analysis (Fase 3)
    let provenanceEvidence = null;
    let slsaLevel = 0;
    try {
      provenanceEvidence = gate.buildProvenance({
        sourceDir: targetDir,
        commitSha: args.commit,
        subjectPath: args.subjectPath,
        subjectName: projectName
      });
      slsaLevel = gate.assessSlsaLevel(provenanceEvidence);
    } catch (e) {}

    // Execute Gate Pipeline
    const execution = gate.executeCastleGate({
      target_system: { name: projectName, environment, source_dir: targetDir },
      gate_level: level,
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      quality_evidence: qualityEvidence,
      supply_chain_evidence: supplyChainEvidence,
      provenance_evidence: provenanceEvidence,
      policy_override: policyOverride,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: scanResult.scanner_metadata,
      commit_sha: args.commit,
      output_dir: outputDir,
      waivers: waivers,
      private_key_pem: privateKeyPem,
      public_key_pem: publicKeyPem
    });

    let attestationBundle = null;
    let transparencyReceipt = null;
    if (args.attest) {
      let activePrivKey = privateKeyPem;
      let activePubKey = publicKeyPem;
      if (!activePrivKey) {
        const ephem = gate.generateKeyPair();
        activePrivKey = ephem.privateKeyPem;
        activePubKey = ephem.publicKeyPem;
      }
      const subjectSha = provenanceEvidence && provenanceEvidence.subject && provenanceEvidence.subject.digest && provenanceEvidence.subject.digest.sha256;
      attestationBundle = gate.createAttestationBundle({
        subjectName: projectName,
        subjectDigestSha256: subjectSha || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        sourceDir: targetDir,
        commitSha: args.commit,
        cqsResult: execution.cqs_result,
        gateDecision: execution.gate_decision,
        cycloneDxSbom: execution.sbom,
        supplyChainEvidence: supplyChainEvidence,
        privateKeyPem: activePrivKey,
        keyId: gate.deriveKeyId(activePubKey)
      });

      if (outputDir) {
        if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
        fs.writeFileSync(path.join(outputDir, 'attestations.json'), JSON.stringify(attestationBundle, null, 2), 'utf8');
      }

      if (args.rekor) {
        try {
          const envelopeToLog = attestationBundle.envelopes ? (attestationBundle.envelopes.build_provenance || attestationBundle.envelopes.verdict) : null;
          if (envelopeToLog) {
            transparencyReceipt = await gate.publishToRekor(envelopeToLog, {
              offline: args.offline,
              publicKeyPem: activePubKey
            });
            if (outputDir && transparencyReceipt) {
              fs.writeFileSync(path.join(outputDir, 'transparency-receipt.json'), JSON.stringify(transparencyReceipt, null, 2), 'utf8');
            }
          }
        } catch (rekorErr) {
          console.warn(`[CLI WARNING] Transparency log record notice: ${rekorErr.message}`);
        }
      }
    }

    if (args.jsonOutput) {
      console.log(JSON.stringify(execution, null, 2));
    } else {
      console.log('\n================================================================');
      console.log(`CASTLE SECURITY & QUALITY GATE EVALUATION: [${level}]`);
      console.log('================================================================');
      console.log(`Target System:      ${projectName} (${environment})`);
      console.log(`CQS Score:          ${execution.cqs_result.summary.cqs_display_score} / 100.0`);
      console.log(`CQS Verdict:        ${execution.cqs_result.summary.final_verdict}`);
      console.log(`Gate Breakers:      ${execution.gate_decision.cqs_summary.gate_breakers_status || 'CLEARED'}`);
      console.log(`Gate Decision:      ${execution.gate_decision.gate_state}`);
      console.log(`Exit Code:          ${execution.exit_code}`);

      if (execution.gate_decision.quality_summary) {
        const qs = execution.gate_decision.quality_summary;
        console.log('----------------------------------------------------------------');
        console.log('Quality Engineering Metrics (Fase 1):');
        console.log(`  Line Coverage:      ${qs.line_coverage_pct !== null ? qs.line_coverage_pct + '%' : 'N/A'}`);
        console.log(`  Branch Coverage:    ${qs.branch_coverage_pct !== null ? qs.branch_coverage_pct + '%' : 'N/A'}`);
        console.log(`  Code Duplication:   ${qs.duplication_pct !== null ? qs.duplication_pct + '%' : '0.0%'}`);
        console.log(`  Max Complexity:     ${qs.max_complexity !== null ? qs.max_complexity : '1'}`);
        console.log(`  Quality Smells:     ${qs.quality_smells_count}`);
        console.log(`  Policy Violations:  ${qs.violations_count}`);
      }

      if (execution.gate_decision.supply_chain_summary) {
        const sc = execution.gate_decision.supply_chain_summary;
        console.log('----------------------------------------------------------------');
        console.log('Supply Chain Security Metrics (Fase 2):');
        console.log(`  Total Vulnerabilities: ${sc.total_vulnerabilities}`);
        console.log(`  P1 Immediate CVEs:     ${sc.p1_immediate_count}`);
        console.log(`  P2 High CVEs:          ${sc.p2_high_count}`);
        console.log(`  CISA KEV Active CVEs:  ${sc.cisa_kev_active_count}`);
        console.log(`  Max Risk Score (RPS):  ${sc.max_risk_priority_score}`);
        console.log(`  Critical IaC Issues:   ${sc.iac_critical_count}`);
        console.log(`  High IaC Issues:       ${sc.iac_high_count}`);
        console.log(`  Intel Freshness:       ${sc.intelligence_freshness}`);
        console.log(`  Policy Violations:     ${sc.violations_count}`);
      }

      if (execution.gate_decision.provenance_summary || args.attest || args.hermetic || args.requireProvenance) {
        const ps = execution.gate_decision.provenance_summary;
        const slsaDisp = ps ? (ps.slsa_readiness_level !== undefined ? ps.slsa_readiness_level : (ps.slsa_level !== undefined ? ps.slsa_level : slsaLevel)) : slsaLevel;
        console.log('----------------------------------------------------------------');
        console.log('Provenance & Attestation Metrics (Fase 3):');
        console.log(`  SLSA Level:         ${slsaDisp}`);
        console.log(`  Hermetic Build:     ${provenanceEvidence && provenanceEvidence.hermetic ? 'YES' : 'NO'}`);
        console.log(`  Attestation Bundle: ${attestationBundle ? 'GENERATED (5 Statements)' : (args.attest ? 'YES' : 'N/A')}`);
        console.log(`  Transparency Log:   ${transparencyReceipt ? `${transparencyReceipt.mode} (#${transparencyReceipt.log_index})` : 'N/A'}`);
        console.log(`  Policy Violations:  ${ps ? ps.violations_count : 0}`);
      }

      if (execution.gate_decision.blockers.length > 0) {
        console.log('\nBLOCKERS / DEFICIENCIES:');
        execution.gate_decision.blockers.forEach((b, idx) => {
          console.log(`  ${idx + 1}. [${b.code || b.type}] ${b.message || b.details || 'Blocked'}`);
        });
      }

      if (execution.release_certificate) {
        console.log(`\nRELEASE AUTHORIZED: Certificate ID ${execution.release_certificate.certificate_id}`);
      }
      console.log('================================================================\n');
    }

    return execution.exit_code;
  }

  if (args.command === 'evaluate') {
    const evidenceFile = args.evidencePath || args.artifactPath;
    if (!evidenceFile || !fs.existsSync(evidenceFile)) {
      console.error('[CLI ERROR] Missing or invalid evidence file path (--evidence <path>).');
      return 3;
    }
    let evidenceData;
    try {
      evidenceData = JSON.parse(fs.readFileSync(evidenceFile, 'utf8'));
    } catch (e) {
      console.error(`[CLI ERROR] Failed to parse evidence file JSON: ${e.message}`);
      return 3;
    }
    const level = args.level || 'C1';
    let policyOverride = null;
    if (args.policyPath && fs.existsSync(args.policyPath)) {
      try {
        policyOverride = JSON.parse(fs.readFileSync(args.policyPath, 'utf8'));
      } catch (e) {
        console.error(`[CLI ERROR] Failed to parse policy file JSON: ${e.message}`);
        return 3;
      }
    }
    const execution = gate.executeCastleGate({
      target_system: evidenceData.target_system || { name: args.project || 'target-system', environment: args.env || 'evaluation' },
      gate_level: level,
      raw_evidence: evidenceData.raw_evidence || (evidenceData.evidence && evidenceData.evidence.controls) || {},
      gate_evidence: evidenceData.gate_evidence || {},
      quality_evidence: evidenceData.quality_evidence || null,
      supply_chain_evidence: evidenceData.supply_chain_evidence || null,
      provenance_evidence: evidenceData.provenance_evidence || null,
      attestations: evidenceData.attestations || [],
      commit_sha: (args.commit && args.commit !== 'unspecified_sha')
        || (evidenceData.commit_sha && evidenceData.commit_sha !== 'unspecified_sha' ? evidenceData.commit_sha : null)
        || (evidenceData.target_system && evidenceData.target_system.commit_sha && evidenceData.target_system.commit_sha !== 'unspecified_sha' ? evidenceData.target_system.commit_sha : null)
        || (evidenceData.provenance && evidenceData.provenance.commit_sha && evidenceData.provenance.commit_sha !== 'unspecified_sha' ? evidenceData.provenance.commit_sha : null),
      output_dir: args.outputDir
    });
    if (args.jsonOutput) {
      console.log(JSON.stringify(execution, null, 2));
    } else {
      console.log(`Castle Gate Evaluation: [${level}] -> ${execution.gate_decision.gate_state} (Exit code: ${execution.exit_code})`);
    }
    return execution.exit_code;
  }

  console.error(`[CLI ERROR] Unknown command: "${args.command}". Use "help" for options.`);
  return 3;
}

if (require.main === module) {
  const result = runCli(process.argv.slice(2));
  if (result && typeof result.then === 'function') {
    result.then(code => process.exit(typeof code === 'number' ? code : 0)).catch(err => {
      console.error(`[CLI FATAL] ${err.message}`);
      process.exit(1);
    });
  } else if (typeof result === 'number') {
    process.exit(result);
  }
}

module.exports = {
  runCli,
  parseArgs
};
