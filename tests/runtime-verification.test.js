/**
 * Castle Security & Quality Gate — Phase 4: Runtime Verification & Drift Detection Test Suite
 * 
 * Tests:
 * 1. Artifact Identity & Cryptographic Tampering Detection
 * 2. Container Image Digest Pinning vs Mutable Tags
 * 3. Configuration Drift & Sensitive Secret Masking (Zero Leakage)
 * 4. Environment Boundary Preservation
 * 5. Drift Lifecycle & Return to Compliance (Restoration)
 * 6. Trust Boundaries & Claim Degradation (Fail-Closed)
 * 7. Policy Integration & Single Policy Authority in GateDecisionEngine
 * 8. Independent Verification in castle-verify (Offline Assurance)
 */

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const gate = require('../castle-gate/index');
const { observeArtifact, observeContainer, observeConfiguration, observeEnvironment, createRuntimeSnapshot } = require('../castle-gate/runtime/runtime-observer');
const { compareRuntimeState, DRIFT_SEVERITY_LEVELS } = require('../castle-gate/runtime/drift-comparator');
const { evaluateRuntimeRules } = require('../castle-gate/policy/runtime-evaluator');
const { verifyAssuranceArtifact } = require('../castle-gate/verifier/castle-verify');
const { EvidenceLedger } = require('../castle-gate/evidence/evidence-chain');

// Signs a payload as Castle Gate does (Ed25519 over RFC 8785) so castle-verify can authenticate it
// against an operator-supplied key. Unsigned, digest-only artifacts are always INVALID.
function signRuntimeTestBaseline(rawCert, keys) {
  const signed = gate.signPayload(rawCert, keys.privateKeyPem);
  return {
    ...rawCert,
    integrity: {
      certificate_digest: signed.canonical_sha256,
      pki_signature_extension: { enabled: true, algorithm: 'ed25519', signature_base64: signed.signature_base64 }
    }
  };
}
function signRuntimeTestSnapshot(snap, keys) {
  const { integrity, ...raw } = snap;
  return { ...snap, integrity: { ...integrity, signed: true, signature: gate.signPayload(raw, keys.privateKeyPem) } };
}

describe('Castle Gate — Phase 4: Runtime Verification & Drift Detection', () => {

  // =========================================================================
  // GROUP 1: ARTIFACT IDENTITY & INTEGRITY
  // =========================================================================

  it('1. Artifact Identity Coincidente: Hash idéntico produce MATCH y cero drift', () => {
    const tempFile = path.join(os.tmpdir(), `cg-test-art-pass-${Date.now()}.js`);
    fs.writeFileSync(tempFile, 'console.log("release-v1.4.0-valid");\n', 'utf8');

    try {
      const obs = observeArtifact(tempFile);
      assert.strictEqual(obs.status, 'OBSERVED');
      assert.strictEqual(obs.trust_level, 'DIRECTLY_VERIFIED');
      assert.ok(obs.sha256);

      const comparison = compareRuntimeState(
        { artifact_sha256: obs.sha256 },
        { observations: { artifact: obs } }
      );

      assert.strictEqual(comparison.status, 'NO_DRIFT');
      assert.strictEqual(comparison.drift_detected, false);
      assert.strictEqual(comparison.diff_summary.artifact.status, 'MATCH');
    } finally {
      if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile);
    }
  });

  it('2. Artifact Digest Mismatch: Detección de manipulación (DRIFT-ART-01, CRITICAL)', () => {
    const tempFile = path.join(os.tmpdir(), `cg-test-art-tamper-${Date.now()}.js`);
    fs.writeFileSync(tempFile, 'console.log("authorized-code");\n', 'utf8');

    try {
      const authorizedSha = crypto.createHash('sha256').update('authorized-content-original').digest('hex');
      const obs = observeArtifact(tempFile);

      const comparison = compareRuntimeState(
        { artifact_sha256: authorizedSha },
        { observations: { artifact: obs } }
      );

      assert.strictEqual(comparison.status, 'DRIFT_DETECTED');
      assert.strictEqual(comparison.drift_detected, true);
      assert.strictEqual(comparison.overall_drift_severity, 'CRITICAL');
      const finding = comparison.findings.find(f => f.code === 'DRIFT-ART-01');
      assert.ok(finding, 'Must emit DRIFT-ART-01 finding');
      assert.strictEqual(finding.severity, 'CRITICAL');
    } finally {
      if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile);
    }
  });

  it('3. Artifact Inexistente: Falla con DRIFT-ART-MISSING (CRITICAL, Fail-Closed)', () => {
    const nonexistentPath = path.join(os.tmpdir(), `nonexistent-art-${Date.now()}.js`);
    const obs = observeArtifact(nonexistentPath);

    assert.strictEqual(obs.status, 'ARTIFACT_MISSING');

    const comparison = compareRuntimeState(
      { artifact_sha256: 'a'.repeat(64) },
      { observations: { artifact: obs } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.strictEqual(comparison.overall_drift_severity, 'CRITICAL');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-ART-MISSING'));
  });

  it('4. Reemplazo de Bundle en Caliente: Detección bit a bit tras modificación de archivo', () => {
    const tempFile = path.join(os.tmpdir(), `cg-test-bundle-${Date.now()}.js`);
    fs.writeFileSync(tempFile, 'const v = 1;\n', 'utf8');

    try {
      const obsOriginal = observeArtifact(tempFile);
      const authorizedSha = obsOriginal.sha256;

      // Malicious or accidental hot-patch
      fs.writeFileSync(tempFile, 'const v = 2; // hotpatch\n', 'utf8');
      const obsModified = observeArtifact(tempFile);

      assert.notStrictEqual(obsOriginal.sha256, obsModified.sha256);

      const comparison = compareRuntimeState(
        { artifact_sha256: authorizedSha },
        { observations: { artifact: obsModified } }
      );

      assert.strictEqual(comparison.drift_detected, true);
      assert.strictEqual(comparison.diff_summary.artifact.status, 'MISMATCH');
    } finally {
      if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile);
    }
  });

  // =========================================================================
  // GROUP 2: CONTAINER IMAGE DIGEST PINNING
  // =========================================================================

  it('5. Container Image Pinned: Digest idéntico produce MATCH', () => {
    const digest = 'sha256:' + 'b'.repeat(64);
    const obs = observeContainer(`registry.castillo.com/app@${digest}`);

    assert.strictEqual(obs.status, 'OBSERVED_PINNED');
    assert.strictEqual(obs.is_pinned, true);
    assert.strictEqual(obs.image_digest, digest);

    const comparison = compareRuntimeState(
      { image_digest: digest },
      { observations: { container: obs } }
    );

    assert.strictEqual(comparison.drift_detected, false);
    assert.strictEqual(comparison.diff_summary.container.status, 'MATCH');
  });

  it('6. Container Image Digest Mismatch: Imagen distinta genera DRIFT-IMG-01 (CRITICAL)', () => {
    const authorizedDigest = 'sha256:' + '1'.repeat(64);
    const runningDigest = 'sha256:' + '2'.repeat(64);

    const obs = observeContainer(`registry.castillo.com/app@${runningDigest}`);
    const comparison = compareRuntimeState(
      { image_digest: authorizedDigest },
      { observations: { container: obs } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.strictEqual(comparison.overall_drift_severity, 'CRITICAL');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-IMG-01'));
  });

  it('7. Container Image Mutable Tag: Tag :latest sin digest genera DRIFT-IMG-MUTABLE (HIGH)', () => {
    const authorizedDigest = 'sha256:' + '3'.repeat(64);
    const obs = observeContainer('registry.castillo.com/app:latest');

    assert.strictEqual(obs.status, 'OBSERVED_MUTABLE_TAG');
    assert.strictEqual(obs.is_pinned, false);

    const comparison = compareRuntimeState(
      { image_digest: authorizedDigest },
      { observations: { container: obs } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-IMG-MUTABLE'));
  });

  it('8. Metadata de Contenedor No Confiable: Claim del caller clasificado como CLAIMED', () => {
    const obs = observeContainer({
      image_ref: 'app:v1',
      claimed_only: true
    });

    assert.strictEqual(obs.trust_level, 'CLAIMED');
  });

  // =========================================================================
  // GROUP 3: CONFIGURATION DRIFT & SECRET MASKING
  // =========================================================================

  it('9. Configuration Fingerprint Idéntica: Configuración sin cambios produce MATCH', () => {
    const cfg = { port: 8080, host: '0.0.0.0', enableTls: true };
    const obs = observeConfiguration(cfg);

    const comparison = compareRuntimeState(
      { config_fingerprint: obs.config_fingerprint },
      { observations: { configuration: obs } }
    );

    assert.strictEqual(comparison.drift_detected, false);
    assert.strictEqual(comparison.diff_summary.configuration.status, 'MATCH');
  });

  it('10. Configuration Drift Detectado: Alteración de clave genera DRIFT-CFG-01', () => {
    const cfgAuth = { port: 8080, enableTls: true };
    const obsAuth = observeConfiguration(cfgAuth);

    const cfgRuntime = { port: 8080, enableTls: false }; // Disabled TLS in runtime!
    const obsRuntime = observeConfiguration(cfgRuntime);

    const comparison = compareRuntimeState(
      { config_fingerprint: obsAuth.config_fingerprint },
      { observations: { configuration: obsRuntime } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-CFG-01'));
  });

  it('11. Enmascaramiento Seguro de Secretos: Cero exposición de API keys o contraseñas en huella', () => {
    const cfg = {
      database_password: 'SuperSecretPassword123!',
      api_key: 'sk_live_abcdef123456',
      service_name: 'payment-svc'
    };

    const obs = observeConfiguration(cfg);
    assert.ok(obs.sensitive_keys_masked.includes('database_password'));
    assert.ok(obs.sensitive_keys_masked.includes('api_key'));

    const rawStr = JSON.stringify(obs.sanitized_configuration);
    assert.ok(!rawStr.includes('SuperSecretPassword123!'), 'Plaintext password must not appear');
    assert.ok(!rawStr.includes('sk_live_abcdef123456'), 'Plaintext API key must not appear');
    assert.ok(rawStr.includes('[REDACTED_HMAC:'), 'Must store HMAC digest marker');
  });

  it('12. Configuración Vacía o Inválida: Manejo seguro con huella canónica predeterminada', () => {
    const obs = observeConfiguration(null);
    assert.strictEqual(obs.status, 'CONFIG_EMPTY');
    assert.strictEqual(obs.inspected_keys_count, 0);
    assert.ok(obs.config_fingerprint);
  });

  // =========================================================================
  // GROUP 4: ENVIRONMENT BOUNDARY
  // =========================================================================

  it('13. Environment Idéntico: Ámbito production coincide con authorized state', () => {
    const obs = observeEnvironment({ environment: 'production' });

    const comparison = compareRuntimeState(
      { environment: 'production' },
      { observations: { environment: obs } }
    );

    assert.strictEqual(comparison.drift_detected, false);
    assert.strictEqual(comparison.diff_summary.environment.status, 'MATCH');
  });

  it('14. Environment Mismatch: Artefacto de staging ejecutado en prod genera DRIFT-ENV-01', () => {
    const obs = observeEnvironment({ environment: 'production' });

    const comparison = compareRuntimeState(
      { environment: 'staging' }, // Authorized only for staging
      { observations: { environment: obs } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-ENV-01'));
    assert.strictEqual(comparison.overall_drift_severity, 'HIGH');
  });

  it('15. Environment Metadata Completa: Registra OS, arquitectura y motor de runtime', () => {
    const obs = observeEnvironment();
    assert.strictEqual(obs.runtime_engine, 'node');
    assert.ok(obs.runtime_version.startsWith('v'));
    assert.ok(obs.platform);
    assert.ok(obs.arch);
  });

  // =========================================================================
  // GROUP 5: DRIFT LIFECYCLE & RETURN TO COMPLIANCE (RESTORATION)
  // =========================================================================

  it('16. Snapshot Canónico Determinista: createRuntimeSnapshot genera digest RFC 8785 inmutable', () => {
    const snap = createRuntimeSnapshot({
      target_name: 'test-service',
      environment: 'production',
      artifact: path.resolve(__dirname, '../package.json')
    });

    assert.ok(snap.snapshot_id.startsWith('SNAP-RUN-'));
    assert.strictEqual(snap.schema_version, '1.0.0-runtime');
    assert.ok(snap.integrity.snapshot_digest);
    assert.strictEqual(snap.integrity.canonical_algorithm, 'RFC-8785-JCS');
  });

  it('17. Retorno a la Conformidad (RESTORED): Restablecer el artefacto original elimina el drift', () => {
    const targetPath = path.join(os.tmpdir(), `cg-restore-test-${Date.now()}.txt`);
    fs.writeFileSync(targetPath, 'canonical-content\n', 'utf8');

    try {
      const authorizedDigest = observeArtifact(targetPath).sha256;

      // 1. Alteration -> Drift detected
      fs.writeFileSync(targetPath, 'unauthorized-tampering\n', 'utf8');
      const tamperedObs = observeArtifact(targetPath);
      const driftResult = compareRuntimeState({ artifact: { sha256: authorizedDigest } }, { observations: { artifact: tamperedObs } });
      assert.strictEqual(driftResult.status, 'DRIFT_DETECTED');

      // 2. Restoration -> Returned to compliance
      fs.writeFileSync(targetPath, 'canonical-content\n', 'utf8');
      const restoredObs = observeArtifact(targetPath);
      const restoredResult = compareRuntimeState({ artifact: { sha256: authorizedDigest } }, { observations: { artifact: restoredObs } });
      assert.strictEqual(restoredResult.status, 'NO_DRIFT');
      assert.strictEqual(restoredResult.findings.length, 0);
    } finally {
      if (fs.existsSync(targetPath)) fs.unlinkSync(targetPath);
    }
  });

  it('18. Trazabilidad en EvidenceLedger: Registro encadenado de eventos t0 -> t1 -> t2 con Merkle continuity', () => {
    const ledger = new EvidenceLedger();
    const cert0 = { certificate_id: 'CERT-00', timestamp: '2026-09-06T10:00:00Z', integrity: { certificate_digest: 'a'.repeat(64) } };
    const snap1 = createRuntimeSnapshot({ target_name: 'app-t1', release_certificate_id: 'CERT-00' });
    const snap2 = createRuntimeSnapshot({ target_name: 'app-t2', release_certificate_id: 'CERT-00' });

    ledger.append(cert0);
    ledger.append(snap1);
    ledger.append(snap2);

    assert.strictEqual(ledger.entries.length, 3);
    assert.strictEqual(ledger.entries[0].entry_index, 0);
    assert.strictEqual(ledger.entries[1].parent_hash, ledger.entries[0].entry_hash);
    assert.strictEqual(ledger.entries[2].parent_hash, ledger.entries[1].entry_hash);
    const continuity = ledger.verifyContinuity();
    assert.strictEqual(continuity.valid, true);
  });

  // =========================================================================
  // GROUP 6: TRUST BOUNDARIES & RUNTIME DATA SANITIZATION
  // =========================================================================

  it('19. Comparador ante Snapshot Inválido: Reporta INSUFFICIENT_EVIDENCE fail-closed', () => {
    const res = compareRuntimeState({ artifact: { sha256: 'a'.repeat(64) } }, null);
    assert.strictEqual(res.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(res.findings.some(f => f.code === 'DRIFT-SNAPSHOT-MISSING'));
  });

  it('20. Observación Directa Local: Clasificada como DIRECTLY_VERIFIED sin depender de red', () => {
    const obs = observeArtifact(path.resolve(__dirname, '../package.json'));
    assert.strictEqual(obs.trust_level, 'DIRECTLY_VERIFIED');
    assert.strictEqual(obs.status, 'OBSERVED');
  });

  it('21. Degradación de Metadata del Caller: Claims no verificados marcados como CLAIMED', () => {
    const obs = observeEnvironment({ trust_level: 'CLAIMED' });
    assert.strictEqual(obs.trust_level, 'CLAIMED');
  });

  it('22. Manipulación de Snapshot JSON: Modificación de datos altera hash canónico RFC 8785', () => {
    const snap = createRuntimeSnapshot({ target_name: 'secure-app' });
    const originalHash = snap.integrity.snapshot_digest;

    snap.target_system.name = 'tampered-app';
    const { integrity: _, ...raw } = snap;
    const recomputedHash = crypto.createHash('sha256').update(gate.canonicalize(raw), 'utf8').digest('hex');

    assert.notStrictEqual(originalHash, recomputedHash);
  });

  // =========================================================================
  // GROUP 7: POLICY INTEGRATION & SINGLE POLICY AUTHORITY
  // =========================================================================

  it('23. No Accidental Enforcement: Reglas de drift null o UNSPECIFIED pasan sin bloqueadores', () => {
    const evalResult = evaluateRuntimeRules(null, { status: 'DRIFT_DETECTED' });
    assert.strictEqual(evalResult.passed, true);
    assert.strictEqual(evalResult.violations.length, 0);
    assert.strictEqual(evalResult.summary.enforced, false);
  });

  it('24. Single Policy Authority: GateDecisionEngine bloquea release ante RD-ART-MATCH', () => {
    const passDir = path.resolve('test/fixtures/pass-project');
    const scanResult = gate.runNativeScan(passDir);

    const customPolicy = {
      runtime_drift_rules: {
        require_artifact_match: true
      }
    };

    const runtimeEvidence = {
      status: 'DRIFT_DETECTED',
      findings: [
        {
          code: 'DRIFT-ART-01',
          category: 'ARTIFACT_DRIFT',
          name: 'Artifact Digest Mismatch',
          severity: 'CRITICAL',
          details: 'Runtime bundle modified by unauthorized actor.',
          expected: 'a'.repeat(64),
          actual: 'b'.repeat(64)
        }
      ],
      overall_drift_severity: 'CRITICAL'
    };

    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      policy_override: customPolicy,
      runtime_evidence: runtimeEvidence
    });

    assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
    assert.ok(execution.gate_decision.blockers.some(b => b.code === 'RD-ART-MATCH'));
    assert.strictEqual(execution.release_certificate, null);
    assert.strictEqual(execution.exit_code, 1);
  });

  it('25. Regla require_image_digest_match: Emite veto RD-IMG-MATCH ante deriva de imagen', () => {
    const rules = { require_image_digest_match: true };
    const evidence = {
      findings: [
        {
          code: 'DRIFT-IMG-01',
          category: 'CONTAINER_IMAGE_DRIFT',
          details: 'Image digest mismatch.'
        }
      ]
    };

    const result = evaluateRuntimeRules(rules, evidence);
    assert.strictEqual(result.passed, false);
    assert.ok(result.violations.some(v => v.code === 'RD-IMG-MATCH'));
  });

  it('26. Regla max_allowable_drift_severity: Veta cuando severidad real supera umbral permitido', () => {
    const rules = { max_allowable_drift_severity: 'LOW' };
    const evidence = {
      findings: [{ code: 'DRIFT-CFG-01', category: 'CONFIGURATION_DRIFT' }],
      overall_drift_severity: 'HIGH'
    };

    const result = evaluateRuntimeRules(rules, evidence);
    assert.strictEqual(result.passed, false);
    assert.ok(result.violations.some(v => v.code === 'RD-SEVERITY-EXCEEDED'));
  });

  it('27. Invarianza de Puntuaciones CQS v1.1: Evaluación de runtime no altera CQS score de 65 controles', () => {
    const passDir = path.resolve('test/fixtures/pass-project');
    const scanResult = gate.runNativeScan(passDir);

    const execWithoutRuntime = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed }
    });

    const execWithRuntime = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      runtime_evidence: { status: 'NO_DRIFT', findings: [] }
    });

    assert.strictEqual(execWithoutRuntime.cqs_result.summary.cqs_raw_score, execWithRuntime.cqs_result.summary.cqs_raw_score);
    assert.strictEqual(execWithoutRuntime.cqs_result.summary.cqs_display_score, execWithRuntime.cqs_result.summary.cqs_display_score);
  });

  // =========================================================================
  // GROUP 8: CASTLE-VERIFY STANDALONE RUNTIME VERIFICATION
  // =========================================================================

  it('28. castle-verify Verificación de Runtime Snapshot: Confirma status VALID offline', () => {
    const tempCertPath = path.join(os.tmpdir(), `cert-baseline-${Date.now()}.json`);
    const tempSnapshotPath = path.join(os.tmpdir(), `snap-runtime-${Date.now()}.json`);
    const passFile = path.resolve(__dirname, '../package.json');
    const passSha = observeArtifact(passFile).sha256;

    const operatorKeys = gate.generateKeyPair();
    const fakeCertRaw = {
      certificate_id: 'REL-CERT-TEST-01',
      authorization_status: 'AUTHORIZED_FOR_RELEASE',
      issued_at: new Date().toISOString(),
      target_release_sha: passSha,
      target_system: { environment: 'production' }
    };
    const fakeCert = signRuntimeTestBaseline(fakeCertRaw, operatorKeys);

    const snap = signRuntimeTestSnapshot(createRuntimeSnapshot({
      target_name: 'test-target',
      environment: 'production',
      artifact: passFile
    }), operatorKeys);

    try {
      fs.writeFileSync(tempCertPath, JSON.stringify(fakeCert), 'utf8');
      fs.writeFileSync(tempSnapshotPath, JSON.stringify(snap), 'utf8');

      const verification = verifyAssuranceArtifact({
        artifactPath: tempSnapshotPath,
        artifactType: 'runtime-snapshot',
        publicKeyPem: operatorKeys.publicKeyPem,
        baselinePath: tempCertPath
      });

      assert.strictEqual(verification.status, 'VALID');
      assert.ok(verification.details.some(d => d.includes('verified matching authorized baseline')));
    } finally {
      if (fs.existsSync(tempCertPath)) fs.unlinkSync(tempCertPath);
      if (fs.existsSync(tempSnapshotPath)) fs.unlinkSync(tempSnapshotPath);
    }
  });

  it('29. castle-verify Detección de Discrepancia: Rechaza con status INVALID ante digest mismatch', () => {
    const tempCertPath = path.join(os.tmpdir(), `cert-baseline-mismatch-${Date.now()}.json`);
    const tempSnapshotPath = path.join(os.tmpdir(), `snap-runtime-mismatch-${Date.now()}.json`);
    const passFile = path.resolve(__dirname, '../package.json');

    const operatorKeys = gate.generateKeyPair();
    const fakeCertRaw = {
      certificate_id: 'REL-CERT-TEST-02',
      authorization_status: 'AUTHORIZED_FOR_RELEASE',
      issued_at: new Date().toISOString(),
      target_release_sha: 'e'.repeat(64), // Authorized digest different!
      target_system: { environment: 'production' }
    };
    const fakeCert = signRuntimeTestBaseline(fakeCertRaw, operatorKeys);

    const snap = signRuntimeTestSnapshot(createRuntimeSnapshot({
      target_name: 'test-target',
      environment: 'production',
      artifact: passFile
    }), operatorKeys);

    try {
      fs.writeFileSync(tempCertPath, JSON.stringify(fakeCert), 'utf8');
      fs.writeFileSync(tempSnapshotPath, JSON.stringify(snap), 'utf8');

      const verification = verifyAssuranceArtifact({
        artifactPath: tempSnapshotPath,
        artifactType: 'runtime-snapshot',
        publicKeyPem: operatorKeys.publicKeyPem,
        baselinePath: tempCertPath
      });

      assert.strictEqual(verification.status, 'INVALID');
      assert.ok(verification.details.some(d => d.includes('Runtime artifact digest mismatch')));
    } finally {
      if (fs.existsSync(tempCertPath)) fs.unlinkSync(tempCertPath);
      if (fs.existsSync(tempSnapshotPath)) fs.unlinkSync(tempSnapshotPath);
    }
  });

  // =========================================================================
  // GROUP 9: RUNNING WORKLOAD -> ARTIFACT BINDING
  // =========================================================================

  it('30. Workload Path Mismatch: Binario en ejecución difiere del artefacto (DRIFT-WRK-MISMATCH, CRITICAL)', () => {
    const tempArt = path.join(os.tmpdir(), `cg-workload-art-${Date.now()}.js`);
    fs.writeFileSync(tempArt, 'console.log("release-bundle");\n', 'utf8');

    try {
      const obs = observeArtifact(tempArt, {
        workload_binding: {
          running_pid: 1234,
          running_binary: 'C:\\unauthorized\\rogue-runner.exe',
          target_path: tempArt
        }
      });

      assert.strictEqual(obs.workload_binding.status, 'WORKLOAD_PATH_MISMATCH');

      const comparison = compareRuntimeState(
        { artifact_sha256: obs.sha256, target_path: tempArt },
        { observations: { artifact: obs } }
      );

      assert.strictEqual(comparison.drift_detected, true);
      assert.strictEqual(comparison.overall_drift_severity, 'CRITICAL');
      const finding = comparison.findings.find(f => f.code === 'DRIFT-WRK-MISMATCH');
      assert.ok(finding, 'Must emit DRIFT-WRK-MISMATCH');
      assert.strictEqual(finding.severity, 'CRITICAL');
    } finally {
      if (fs.existsSync(tempArt)) fs.unlinkSync(tempArt);
    }
  });

  it('31. Workload Bound Verified: Binario en ejecución verificado coincide con artefacto en disco', () => {
    const tempArt = path.join(os.tmpdir(), `cg-workload-bound-${Date.now()}.js`);
    fs.writeFileSync(tempArt, 'console.log("verified-app");\n', 'utf8');

    try {
      const obs = observeArtifact(tempArt, {
        workload_binding: {
          running_pid: 4321,
          running_binary: tempArt,
          target_path: tempArt
        }
      });

      assert.strictEqual(obs.workload_binding.status, 'WORKLOAD_BOUND_VERIFIED');

      const comparison = compareRuntimeState(
        { artifact_sha256: obs.sha256, target_path: tempArt },
        { observations: { artifact: obs } }
      );

      assert.strictEqual(comparison.drift_detected, false);
      assert.strictEqual(comparison.diff_summary.artifact.status, 'MATCH');
    } finally {
      if (fs.existsSync(tempArt)) fs.unlinkSync(tempArt);
    }
  });

  it('32. Workload Unresolvable: Sin evidencia de proceso en ejecución genera INSUFFICIENT_EVIDENCE', () => {
    const tempArt = path.join(os.tmpdir(), `cg-workload-unresolved-${Date.now()}.js`);
    fs.writeFileSync(tempArt, 'console.log("disk-only");\n', 'utf8');

    try {
      const obs = observeArtifact(tempArt); // default: ARTIFACT_ON_DISK_ONLY
      assert.strictEqual(obs.workload_binding.status, 'ARTIFACT_ON_DISK_ONLY');

      // When policy demands strict workload binding
      const comparison = compareRuntimeState(
        { artifact_sha256: obs.sha256, require_workload_binding: true },
        { observations: { artifact: obs } }
      );

      assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
      const finding = comparison.findings.find(f => f.code === 'DRIFT-WRK-UNRESOLVED');
      assert.ok(finding, 'Must emit DRIFT-WRK-UNRESOLVED');
      assert.strictEqual(finding.severity, 'HIGH');
    } finally {
      if (fs.existsSync(tempArt)) fs.unlinkSync(tempArt);
    }
  });

  it('33. Workload Claimed Degradation: Afirmación del caller sin evidencia del OS degradada a CLAIMED', () => {
    const tempArt = path.join(os.tmpdir(), `cg-workload-claimed-${Date.now()}.js`);
    fs.writeFileSync(tempArt, 'console.log("claimed-only");\n', 'utf8');

    try {
      const obs = observeArtifact(tempArt, {
        workload_binding: {
          caller_claimed_pid: 9999
        }
      });

      assert.strictEqual(obs.workload_binding.status, 'WORKLOAD_CLAIMED');
      assert.strictEqual(obs.workload_binding.trust_level, 'CLAIMED');
    } finally {
      if (fs.existsSync(tempArt)) fs.unlinkSync(tempArt);
    }
  });

  // =========================================================================
  // GROUP 10: CONTAINER RUNTIME ADAPTER & TRUST BOUNDARY
  // =========================================================================

  it('34. Container Metadata Caller Degradation: String o dict del caller asignado estrictamente a CLAIMED', () => {
    const obs = observeContainer('my-app:v1.0.0');
    assert.strictEqual(obs.trust_level, 'CLAIMED');
    assert.strictEqual(obs.controlled_runtime, false);

    const obsDict = observeContainer({ image: 'my-app@sha256:' + 'a'.repeat(64) });
    assert.strictEqual(obsDict.trust_level, 'CLAIMED');
  });

  it('35. Container Controlled Runtime Adapter: Query directa a motor devuelve DIRECTLY_VERIFIED', () => {
    const controlledAdapter = gate.createControlledRuntimeAdapter({
      engine: 'mock',
      queryFn: (id) => ({
        container_id: id,
        image_name: 'registry.castillo.com/auth-app',
        image_id: 'sha256:' + 'f'.repeat(64),
        container_state: 'running'
      })
    });

    const adapterResult = gate.observeContainerRuntime({
      container_id: 'ctr-abc-123',
      runtimeAdapter: controlledAdapter
    });

    assert.strictEqual(adapterResult.status, 'OBSERVED_PINNED');
    assert.strictEqual(adapterResult.trust_level, 'DIRECTLY_VERIFIED');
    assert.strictEqual(adapterResult.controlled_runtime, true);
    assert.strictEqual(adapterResult.image_digest, 'sha256:' + 'f'.repeat(64));
  });

  it('36. Container Runtime Engine Fail-Closed: Motor inaccesible reporta UNAVAILABLE fail-closed', () => {
    const controlledAdapter = gate.createControlledRuntimeAdapter({
      engine: 'docker',
      queryFn: () => {
        const err = new Error('connect ENOENT /var/run/docker.sock');
        err.code = 'ENOENT';
        throw err;
      }
    });

    const adapterResult = gate.observeContainerRuntime({
      container_id: 'non-existent-ctr-999',
      runtimeAdapter: controlledAdapter
    });

    assert.strictEqual(adapterResult.status, 'CONTAINER_ENGINE_UNAVAILABLE');
    assert.strictEqual(adapterResult.trust_level, 'UNAVAILABLE');
    assert.strictEqual(adapterResult.controlled_runtime, false);

    const comparison = compareRuntimeState(
      { image_digest: 'sha256:' + 'f'.repeat(64) },
      { observations: { container: adapterResult } }
    );

    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-IMG-UNAVAILABLE'));
  });

  it('37. Container Image Digest Drift: Deriva entre imagen en runtime y baseline autorizada', () => {
    const controlledAdapter = gate.createControlledRuntimeAdapter({
      engine: 'mock',
      queryFn: (id) => ({
        container_id: id,
        image_name: 'registry.castillo.com/auth-app',
        image_id: 'sha256:' + '9'.repeat(64),
        container_state: 'running'
      })
    });

    const adapterResult = gate.observeContainerRuntime({
      container_id: 'ctr-xyz-789',
      runtimeAdapter: controlledAdapter
    });

    const comparison = compareRuntimeState(
      { image_digest: 'sha256:' + '8'.repeat(64) },
      { observations: { container: adapterResult } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.strictEqual(comparison.overall_drift_severity, 'CRITICAL');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-IMG-01'));
  });

  // =========================================================================
  // GROUP 11: AUTHORIZED BASELINE AUTHENTICATION & SECRET SAFETY
  // =========================================================================

  it('38. Caller Raw Baseline Rejection: Diccionario sin firma ni digest autenticado clasificado como UNTRUSTED', () => {
    const rawCallerBaseline = {
      target_release_sha: 'a'.repeat(64),
      environment: 'production'
    };

    const resolved = gate.resolveAuthorizedBaseline(rawCallerBaseline);
    assert.ok(resolved.status === 'BASELINE_UNAUTHENTICATED' || resolved.status === 'UNAUTHENTICATED');
    assert.strictEqual(resolved.trust_level, 'UNTRUSTED');

    const comparison = compareRuntimeState(
      resolved,
      { observations: { artifact: { status: 'OBSERVED', sha256: 'a'.repeat(64), trust_level: 'DIRECTLY_VERIFIED' } } }
    );

    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-BASELINE-UNTRUSTED'));
  });

  it('39. Tampered Baseline Certificate: Certificado con digest canónico alterado rechazado con INVALID', () => {
    const tempTamperedCert = path.join(os.tmpdir(), `tampered-cert-${Date.now()}.json`);
    const validRaw = {
      certificate_id: 'CERT-TAMPER-TEST',
      target_release_sha: 'c'.repeat(64)
    };
    const validDigest = crypto.createHash('sha256').update(gate.canonicalize(validRaw), 'utf8').digest('hex');

    // Tamper the payload while retaining the original digest
    const tamperedCert = {
      ...validRaw,
      target_release_sha: 'd'.repeat(64), // tampered!
      integrity: { certificate_digest: validDigest }
    };

    try {
      fs.writeFileSync(tempTamperedCert, JSON.stringify(tamperedCert), 'utf8');
      const resolved = gate.resolveAuthorizedBaseline(tempTamperedCert);

      assert.ok(resolved.status === 'BASELINE_INVALID' || resolved.status === 'INVALID');
      assert.strictEqual(resolved.integrity_verified, false);

      const comparison = compareRuntimeState(
        resolved,
        { observations: { artifact: { status: 'OBSERVED', sha256: 'd'.repeat(64) } } }
      );

      assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
      assert.ok(comparison.findings.some(f => f.code === 'DRIFT-BASELINE-TAMPERED'));
    } finally {
      if (fs.existsSync(tempTamperedCert)) fs.unlinkSync(tempTamperedCert);
    }
  });

  it('40. Authenticated Baseline Certificate: Certificado con digest canónico RFC 8785 verificado', () => {
    const tempValidCert = path.join(os.tmpdir(), `valid-cert-${Date.now()}.json`);
    const validRaw = {
      certificate_id: 'CERT-VALID-01',
      target_release_sha: 'f'.repeat(64),
      environment: 'production'
    };
    const validDigest = crypto.createHash('sha256').update(gate.canonicalize(validRaw), 'utf8').digest('hex');
    const validCert = {
      ...validRaw,
      integrity: { certificate_digest: validDigest }
    };

    try {
      fs.writeFileSync(tempValidCert, JSON.stringify(validCert), 'utf8');
      const resolved = gate.resolveAuthorizedBaseline(tempValidCert);

      assert.strictEqual(resolved.status, 'AUTHORIZED_BASELINE_VERIFIED');
      assert.strictEqual(resolved.trust_level, 'VERIFIED');
      assert.strictEqual(resolved.integrity_verified, true);
      assert.strictEqual(resolved.baseline.target_release_sha, 'f'.repeat(64));
    } finally {
      if (fs.existsSync(tempValidCert)) fs.unlinkSync(tempValidCert);
    }
  });

  it('41. Secret Masking Deterministic Drift: Modificación de clave secreta detectada sin fuga de texto plano', () => {
    const authCfg = { db_pass: 'AlphaSecret#2026', service: 'auth-svc' };
    const runtimeCfg = { db_pass: 'BetaSecret#2026', service: 'auth-svc' };

    const obsAuth = observeConfiguration(authCfg);
    const obsRuntime = observeConfiguration(runtimeCfg);

    // Assert zero plaintext in sanitized configurations
    assert.strictEqual(JSON.stringify(obsAuth.sanitized_configuration).includes('AlphaSecret#2026'), false);
    assert.strictEqual(JSON.stringify(obsRuntime.sanitized_configuration).includes('BetaSecret#2026'), false);

    // Both contain deterministic HMAC tags
    assert.ok(obsAuth.sanitized_configuration.db_pass.startsWith('[REDACTED_HMAC:'));
    assert.ok(obsRuntime.sanitized_configuration.db_pass.startsWith('[REDACTED_HMAC:'));
    assert.notStrictEqual(obsAuth.config_fingerprint, obsRuntime.config_fingerprint);

    const comparison = compareRuntimeState(
      { config_fingerprint: obsAuth.config_fingerprint },
      { observations: { configuration: obsRuntime } }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-CFG-01'));
  });

  // =========================================================================
  // GROUP 12: POLICY IDENTITY & SINGLE POLICY AUTHORITY
  // =========================================================================

  it('42. Policy Identity Coincidente: Misma política en baseline y runtime produce MATCH', () => {
    const policyHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const comparison = compareRuntimeState(
      { policy_sha256: policyHash },
      { policy_sha256: policyHash }
    );

    assert.strictEqual(comparison.diff_summary.policy.status, 'MATCH');
    assert.strictEqual(comparison.drift_detected, false);
  });

  it('43. Policy Drift Detectado: Política alterada genera DRIFT-POL-01 con severidad HIGH', () => {
    const authPolicy = '1'.repeat(64);
    const runtimePolicy = '2'.repeat(64);

    const comparison = compareRuntimeState(
      { policy_sha256: authPolicy },
      { policy_sha256: runtimePolicy }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.strictEqual(comparison.diff_summary.policy.status, 'MISMATCH');
    const finding = comparison.findings.find(f => f.code === 'DRIFT-POL-01');
    assert.ok(finding, 'Must emit DRIFT-POL-01');
    assert.strictEqual(finding.severity, 'HIGH');
  });

  it('44. Policy Authority Veto: require_policy_match bloquea release en GateDecisionEngine ante RD-POL-MATCH', () => {
    const passDir = path.resolve('test/fixtures/pass-project');
    const scanResult = gate.runNativeScan(passDir);

    const customPolicy = {
      runtime_drift_rules: {
        require_policy_match: true
      }
    };

    const runtimeEvidence = {
      status: 'DRIFT_DETECTED',
      findings: [
        {
          code: 'DRIFT-POL-01',
          category: 'POLICY_DRIFT',
          name: 'Active Runtime Policy Altered',
          severity: 'HIGH',
          details: 'Active runtime policy hash does not match authorized release policy hash.',
          expected: '1'.repeat(64),
          actual: '2'.repeat(64)
        }
      ],
      overall_drift_severity: 'HIGH'
    };

    const execution = gate.executeCastleGate({
      target_system: { name: 'PassProject', environment: 'production', source_dir: passDir },
      gate_level: 'C1',
      raw_evidence: scanResult.raw_evidence,
      gate_evidence: scanResult.gate_evidence,
      detailed_findings: scanResult.detailed_findings,
      scanner_metadata: { probes_executed: scanResult.probes_executed },
      policy_override: customPolicy,
      runtime_evidence: runtimeEvidence
    });

    assert.strictEqual(execution.gate_decision.gate_state, 'BLOCKED');
    assert.ok(execution.gate_decision.blockers.some(b => b.code === 'RD-POL-MATCH'));
    assert.strictEqual(execution.release_certificate, null);
    assert.strictEqual(execution.exit_code, 1);
  });

  // =========================================================================
  // GROUP 13: TRUSTED SIGNER & REVOCATION IN BASELINE (CASES 45–50)
  // =========================================================================

  it('45. Baseline Signer Untrusted: Firma válida pero clave no registrada en TrustAnchorStore rechazada como UNTRUSTED', () => {
    const untrustedKeyPair = crypto.generateKeyPairSync('ed25519');
    const untrustedPriv = untrustedKeyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const untrustedPub = untrustedKeyPair.publicKey.export({ type: 'spki', format: 'pem' });

    const rawCert = {
      certificate_id: 'CERT-UNTRUSTED-SIGNER-01',
      target_release_sha: 'a'.repeat(64),
      environment: 'production'
    };
    const canonicalStr = gate.canonicalize(rawCert);
    const digest = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
    const sig = crypto.sign(null, Buffer.from(canonicalStr, 'utf8'), untrustedPriv).toString('base64');

    const baseline = {
      ...rawCert,
      integrity: {
        certificate_digest: digest,
        pki_signature_extension: {
          signature_base64: sig,
          public_key_pem: untrustedPub,
          key_id: gate.deriveKeyId(untrustedPub)
        }
      }
    };

    const resolved = gate.resolveAuthorizedBaseline(baseline);
    assert.strictEqual(resolved.status, 'BASELINE_SIGNATURE_VALID_UNTRUSTED');
    assert.strictEqual(resolved.trust_level, 'UNTRUSTED');

    const comparison = gate.compareRuntimeState(
      resolved,
      { observations: { artifact: { status: 'OBSERVED', sha256: 'a'.repeat(64), trust_level: 'DIRECTLY_VERIFIED' } } }
    );
    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-BASELINE-UNTRUSTED'));
  });

  it('46. Baseline Signer Revoked: Clave en TrustAnchorStore pero revocada en manifest rechazada con BASELINE_REVOKED', () => {
    const { TrustAnchorStore } = require('../castle-gate/crypto/trust-anchor');
    const { createRevocationManifest } = require('../castle-gate/crypto/key-revocation');

    const keyPair = crypto.generateKeyPairSync('ed25519');
    const privPem = keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const pubPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' });
    const keyId = gate.deriveKeyId(pubPem);

    const store = new TrustAnchorStore([
      { key_id: keyId, public_key_pem: pubPem, trust_level: 'OFFICIAL_ROOT' }
    ]);

    const revocationManifest = createRevocationManifest([
      { key_id: keyId, revoked_at: '2026-01-01T00:00:00.000Z', scope: { invalidates_prior_certificates: true } }
    ], privPem);

    const rawCert = {
      certificate_id: 'CERT-REVOKED-KEY-01',
      target_release_sha: 'b'.repeat(64),
      issued_at: '2026-05-01T00:00:00.000Z'
    };
    const canonicalStr = gate.canonicalize(rawCert);
    const digest = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
    const sig = crypto.sign(null, Buffer.from(canonicalStr, 'utf8'), privPem).toString('base64');

    const baseline = {
      ...rawCert,
      integrity: {
        certificate_digest: digest,
        pki_signature_extension: {
          signature_base64: sig,
          public_key_pem: pubPem,
          key_id: keyId
        }
      }
    };

    const resolved = gate.resolveAuthorizedBaseline(baseline, {
      trustAnchorStore: store,
      revocationManifest: revocationManifest
    });

    assert.strictEqual(resolved.status, 'BASELINE_REVOKED');
    assert.strictEqual(resolved.trust_level, 'UNTRUSTED');

    const comparison = gate.compareRuntimeState(
      resolved,
      { observations: { artifact: { status: 'OBSERVED', sha256: 'b'.repeat(64) } } }
    );
    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-BASELINE-REVOKED'));
  });

  it('47. Baseline Signer Expired: Trust anchor expirado fuera de la ventana de validez rechazado', () => {
    const { TrustAnchorStore } = require('../castle-gate/crypto/trust-anchor');

    const keyPair = crypto.generateKeyPairSync('ed25519');
    const privPem = keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const pubPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' });
    const keyId = gate.deriveKeyId(pubPem);

    const expiredStore = new TrustAnchorStore([
      { key_id: keyId, public_key_pem: pubPem, valid_until: '2020-01-01T00:00:00.000Z' }
    ]);

    const rawCert = {
      certificate_id: 'CERT-EXPIRED-ANCHOR-01',
      target_release_sha: 'c'.repeat(64)
    };
    const canonicalStr = gate.canonicalize(rawCert);
    const digest = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
    const sig = crypto.sign(null, Buffer.from(canonicalStr, 'utf8'), privPem).toString('base64');

    const baseline = {
      ...rawCert,
      integrity: {
        certificate_digest: digest,
        pki_signature_extension: {
          signature_base64: sig,
          public_key_pem: pubPem,
          key_id: keyId
        }
      }
    };

    const resolved = gate.resolveAuthorizedBaseline(baseline, { trustAnchorStore: expiredStore });
    assert.strictEqual(resolved.status, 'BASELINE_SIGNATURE_VALID_UNTRUSTED');
    assert.strictEqual(resolved.trust_level, 'UNTRUSTED');
  });

  it('48. Baseline Binding Mismatch Certificate ID: ID de certificado distinto al esperado rechazado con BINDING_MISMATCH', () => {
    const { TrustAnchorStore } = require('../castle-gate/crypto/trust-anchor');

    const keyPair = crypto.generateKeyPairSync('ed25519');
    const privPem = keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const pubPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' });
    const keyId = gate.deriveKeyId(pubPem);

    const store = new TrustAnchorStore([
      { key_id: keyId, public_key_pem: pubPem }
    ]);

    const rawCert = {
      certificate_id: 'CERT-REAL-01',
      target_release_sha: 'd'.repeat(64)
    };
    const canonicalStr = gate.canonicalize(rawCert);
    const digest = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
    const sig = crypto.sign(null, Buffer.from(canonicalStr, 'utf8'), privPem).toString('base64');

    const baseline = {
      ...rawCert,
      integrity: {
        certificate_digest: digest,
        pki_signature_extension: {
          signature_base64: sig,
          public_key_pem: pubPem,
          key_id: keyId
        }
      }
    };

    const resolved = gate.resolveAuthorizedBaseline(baseline, {
      trustAnchorStore: store,
      expected_certificate_id: 'CERT-EXPECTED-DIFFERENT'
    });

    assert.strictEqual(resolved.status, 'BASELINE_BINDING_MISMATCH');
    assert.strictEqual(resolved.trust_level, 'UNTRUSTED');

    const comparison = gate.compareRuntimeState(
      resolved,
      { observations: { artifact: { status: 'OBSERVED', sha256: 'd'.repeat(64) } } }
    );
    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-BASELINE-BINDING-MISMATCH'));
  });

  it('49. Baseline Binding Mismatch Artifact SHA: Hash de artefacto distinto al esperado rechazado con BINDING_MISMATCH', () => {
    const { TrustAnchorStore } = require('../castle-gate/crypto/trust-anchor');

    const keyPair = crypto.generateKeyPairSync('ed25519');
    const privPem = keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const pubPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' });
    const keyId = gate.deriveKeyId(pubPem);

    const store = new TrustAnchorStore([
      { key_id: keyId, public_key_pem: pubPem }
    ]);

    const rawCert = {
      certificate_id: 'CERT-REAL-02',
      target_release_sha: '1'.repeat(64)
    };
    const canonicalStr = gate.canonicalize(rawCert);
    const digest = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
    const sig = crypto.sign(null, Buffer.from(canonicalStr, 'utf8'), privPem).toString('base64');

    const baseline = {
      ...rawCert,
      integrity: {
        certificate_digest: digest,
        pki_signature_extension: {
          signature_base64: sig,
          public_key_pem: pubPem,
          key_id: keyId
        }
      }
    };

    const resolved = gate.resolveAuthorizedBaseline(baseline, {
      trustAnchorStore: store,
      expected_artifact_sha256: '2'.repeat(64)
    });

    assert.strictEqual(resolved.status, 'BASELINE_BINDING_MISMATCH');
    assert.strictEqual(resolved.trust_level, 'UNTRUSTED');
  });

  it('50. Baseline Authorized Verified: Signer confiable, no revocado y bindings correctos produce AUTHORIZED_BASELINE_VERIFIED', () => {
    const { TrustAnchorStore } = require('../castle-gate/crypto/trust-anchor');

    const keyPair = crypto.generateKeyPairSync('ed25519');
    const privPem = keyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const pubPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' });
    const keyId = gate.deriveKeyId(pubPem);

    const store = new TrustAnchorStore([
      { key_id: keyId, public_key_pem: pubPem }
    ]);

    const rawCert = {
      certificate_id: 'CERT-PERFECT-01',
      target_release_sha: '3'.repeat(64),
      environment: 'production'
    };
    const canonicalStr = gate.canonicalize(rawCert);
    const digest = crypto.createHash('sha256').update(canonicalStr, 'utf8').digest('hex');
    const sig = crypto.sign(null, Buffer.from(canonicalStr, 'utf8'), privPem).toString('base64');

    const baseline = {
      ...rawCert,
      integrity: {
        certificate_digest: digest,
        pki_signature_extension: {
          signature_base64: sig,
          public_key_pem: pubPem,
          key_id: keyId
        }
      }
    };

    const resolved = gate.resolveAuthorizedBaseline(baseline, {
      trustAnchorStore: store,
      expected_certificate_id: 'CERT-PERFECT-01',
      expected_artifact_sha256: '3'.repeat(64)
    });

    assert.strictEqual(resolved.status, 'AUTHORIZED_BASELINE_VERIFIED');
    assert.strictEqual(resolved.trust_level, 'VERIFIED');
    assert.strictEqual(resolved.integrity_verified, true);
    assert.strictEqual(resolved.certificate_id, 'CERT-PERFECT-01');
  });

  // =========================================================================
  // GROUP 14: CONTAINER ADAPTER REAL TRUST BOUNDARY (CASES 51–56)
  // =========================================================================

  it('51. Caller Injected Fake Adapter: Adapter arbitrario suministrado por caller degradado estrictamente a CLAIMED', () => {
    const fakeAdapter = () => ({
      image_name: 'registry.castillo.com/rogue-app',
      image_digest: 'sha256:' + '4'.repeat(64),
      container_state: 'running'
    });

    const obs = gate.observeContainerRuntime({
      container_id: 'ctr-fake-01',
      query_adapter: fakeAdapter
    });

    assert.strictEqual(obs.trust_level, 'CLAIMED');
    assert.strictEqual(obs.controlled_runtime, false);
    assert.strictEqual(obs.runtime_source, 'CALLER_INJECTED_ADAPTER');
  });

  it('52. Caller Forged controlled_runtime Flag: Flag controlled_runtime: true en observeContainer ignorado y degradado a CLAIMED', () => {
    const obs = gate.observeContainer(
      { image_ref: 'app@sha256:' + '5'.repeat(64), controlled_runtime: true },
      { controlled_runtime: true }
    );

    assert.strictEqual(obs.trust_level, 'CLAIMED');
    assert.strictEqual(obs.controlled_runtime, false);
    assert.strictEqual(obs.runtime_source, 'CALLER_METADATA');
  });

  it('53. Caller Raw Container Digest Claim: String o dict de caller clasificado estrictamente como CLAIMED', () => {
    const obs = gate.observeContainer('registry.castillo.com/app@sha256:' + '6'.repeat(64));

    assert.strictEqual(obs.trust_level, 'CLAIMED');
    assert.strictEqual(obs.is_pinned, true);
    assert.strictEqual(obs.controlled_runtime, false);
  });

  it('54. Internal Controlled Adapter Query: Adapter interno autorizado obtiene digest y produce DIRECTLY_VERIFIED', () => {
    const internalAdapter = gate.createControlledRuntimeAdapter({
      engine: 'mock',
      queryFn: (id) => ({
        container_id: id,
        image_name: 'registry.castillo.com/secure-app',
        image_id: 'sha256:' + '7'.repeat(64),
        container_state: 'running'
      })
    });

    const obs = gate.observeContainerRuntime({
      container_id: 'ctr-trusted-01',
      runtimeAdapter: internalAdapter
    });

    assert.strictEqual(obs.status, 'OBSERVED_PINNED');
    assert.strictEqual(obs.trust_level, 'DIRECTLY_VERIFIED');
    assert.strictEqual(obs.controlled_runtime, true);
    assert.strictEqual(obs.image_digest, 'sha256:' + '7'.repeat(64));
  });

  it('55. Container ID Query Mismatch: Daemon devuelve ID distinto al target container produce CONTAINER_ID_MISMATCH fail-closed', () => {
    const internalAdapter = gate.createControlledRuntimeAdapter({
      engine: 'mock',
      queryFn: () => ({
        container_id: 'ctr-DIFFERENT-ID',
        image_name: 'registry.castillo.com/secure-app',
        image_id: 'sha256:' + '7'.repeat(64),
        container_state: 'running'
      })
    });

    const obs = gate.observeContainerRuntime({
      container_id: 'ctr-TARGET-ID',
      runtimeAdapter: internalAdapter
    });

    assert.strictEqual(obs.status, 'CONTAINER_ID_MISMATCH');
    assert.strictEqual(obs.trust_level, 'UNVERIFIED');
    assert.strictEqual(obs.controlled_runtime, false);
  });

  it('56. Container Daemon Inaccessible: Daemon apagado reporta CONTAINER_ENGINE_UNAVAILABLE fail-closed', () => {
    const internalAdapter = gate.createControlledRuntimeAdapter({
      engine: 'docker',
      queryFn: () => {
        throw new Error('Docker daemon not running');
      }
    });

    const obs = gate.observeContainerRuntime({
      container_id: 'ctr-any',
      runtimeAdapter: internalAdapter
    });

    assert.strictEqual(obs.status, 'CONTAINER_ENGINE_UNAVAILABLE');
    assert.strictEqual(obs.trust_level, 'UNAVAILABLE');
    assert.strictEqual(obs.controlled_runtime, false);
  });

  // =========================================================================
  // GROUP 15: POLICY HASH PROVENANCE & HMAC COMPARABILITY (CASES 57–64)
  // =========================================================================

  it('57. Caller Raw Policy Hash Claim: String crudo policy_sha256 suministrado por caller clasificado como CALLER_CLAIMED_HASH', () => {
    const obs = gate.observePolicy('8'.repeat(64));

    assert.strictEqual(obs.status, 'CLAIMED');
    assert.strictEqual(obs.provenance, 'CALLER_CLAIMED_HASH');
    assert.strictEqual(obs.trust_level, 'CLAIMED');

    const comparison = gate.compareRuntimeState(
      { policy_sha256: '8'.repeat(64) },
      { observations: { policy: obs } },
      { require_verified_policy: true }
    );

    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-POL-UNVERIFIED'));
  });

  it('58. Internal Policy Resolver Provenance: Policy C1 resuelta internamente produce hash canónico RFC 8785 verificado', () => {
    const obs = gate.observePolicy('C1');

    assert.strictEqual(obs.status, 'RESOLVED');
    assert.strictEqual(obs.provenance, 'INTERNAL_POLICY_RESOLVER');
    assert.strictEqual(obs.trust_level, 'DIRECTLY_VERIFIED');
    assert.strictEqual(obs.gate_level, 'C1');
    assert.ok(obs.policy_sha256);
    assert.strictEqual(obs.policy_sha256.length, 64);
  });

  it('59. Policy Identity Match: Authorized policy C1 vs resolved runtime policy C1 produce MATCH', () => {
    const obs = gate.observePolicy('C1');

    const comparison = gate.compareRuntimeState(
      { policy_sha256: obs.policy_sha256 },
      { observations: { policy: obs } },
      { require_policy_match: true }
    );

    assert.strictEqual(comparison.drift_detected, false);
    assert.strictEqual(comparison.diff_summary.policy.status, 'MATCH');
  });

  it('60. Policy Identity Drift: Authorized policy C1 vs resolved runtime policy C2 produce DRIFT-POL-01 (HIGH)', () => {
    const obsC1 = gate.observePolicy('C1');
    const obsC2 = gate.observePolicy('C2');

    const comparison = gate.compareRuntimeState(
      { policy_sha256: obsC1.policy_sha256 },
      { observations: { policy: obsC2 } },
      { require_policy_match: true }
    );

    assert.strictEqual(comparison.drift_detected, true);
    assert.strictEqual(comparison.diff_summary.policy.status, 'MISMATCH');
    assert.ok(comparison.findings.some(f => f.code === 'DRIFT-POL-01'));
  });

  it('61. Policy Canonicalization Stability: Serialización con diferente orden de claves produce idéntico hash RFC 8785', () => {
    const polA = gate.resolveGatePolicy('C1');
    const reversedKeys = Object.keys(polA).reverse();
    const polB = {};
    for (const k of reversedKeys) polB[k] = polA[k];

    const obsA = gate.observePolicy(polA);
    const obsB = gate.observePolicy(polB);

    assert.strictEqual(obsA.policy_sha256, obsB.policy_sha256);
  });

  it('62. Config HMAC Deterministic Stability: Mismo secreto y mismo key_id producen idéntico fingerprint', () => {
    const cfg1 = { db_pass: 'SecretAlpha#2026', host: 'db.prod.internal' };
    const cfg2 = { db_pass: 'SecretAlpha#2026', host: 'db.prod.internal' };

    const obs1 = gate.observeConfiguration(cfg1, { key_id: 'KEY-CFG-PROD-2026', hmac_key: 'scoped-secret-key-1' });
    const obs2 = gate.observeConfiguration(cfg2, { key_id: 'KEY-CFG-PROD-2026', hmac_key: 'scoped-secret-key-1' });

    assert.strictEqual(obs1.config_fingerprint, obs2.config_fingerprint);
    assert.strictEqual(obs1.key_id, 'KEY-CFG-PROD-2026');
    assert.strictEqual(obs1.config_fingerprint_algorithm, 'RFC-8785-HMAC-SHA256');
  });

  it('63. Config Key Context Mismatch: Misma config pero key_id diferente reporta DRIFT-CFG-INCOMPARABLE (no drift falso)', () => {
    const cfg = { db_pass: 'SecretAlpha#2026', host: 'db.prod.internal' };

    const obsAuth = gate.observeConfiguration(cfg, { key_id: 'KEY-CFG-AUTH-2026', hmac_key: 'key-A' });
    const obsRuntime = gate.observeConfiguration(cfg, { key_id: 'KEY-CFG-RUN-2026', hmac_key: 'key-B' });

    const comparison = gate.compareRuntimeState(
      { config_fingerprint: obsAuth.config_fingerprint, config_key_id: obsAuth.key_id },
      { observations: { configuration: obsRuntime } }
    );

    assert.strictEqual(comparison.status, 'INSUFFICIENT_EVIDENCE');
    const finding = comparison.findings.find(f => f.code === 'DRIFT-CFG-INCOMPARABLE');
    assert.ok(finding, 'Must emit DRIFT-CFG-INCOMPARABLE');
    assert.strictEqual(comparison.diff_summary.configuration.status, 'INCOMPARABLE');
  });

  it('64. Zero Secret and Key Leakage: Ni secretos en texto plano ni la clave HMAC aparecen en snapshots o salidas', () => {
    const rawSecret = 'UltraSecretTokenXYZ9876543210';
    const rawHmacKey = 'SensitiveHmacKeyMaterial2026';

    const obs = gate.observeConfiguration(
      { api_key: rawSecret, service_name: 'payment-gateway' },
      { key_id: 'KEY-CFG-2026', hmac_key: rawHmacKey }
    );
    const snap = gate.createRuntimeSnapshot({
      config: { api_key: rawSecret },
      config_options: { hmac_key: rawHmacKey }
    });

    const serializedObs = JSON.stringify(obs);
    const serializedSnap = JSON.stringify(snap);

    assert.strictEqual(serializedObs.includes(rawSecret), false);
    assert.strictEqual(serializedObs.includes(rawHmacKey), false);
    assert.strictEqual(serializedSnap.includes(rawSecret), false);
    assert.strictEqual(serializedSnap.includes(rawHmacKey), false);
  });

});

