import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Base castle-gate imports
import gate from '../castle-gate/index.js';
import evidenceHelpers from './helpers/complete-evidence.cjs';
const {
  createPAE,
  createDsseEnvelope,
  verifyDsseEnvelope,
  createInTotoStatement,
  generateKeyPair,
  deriveKeyId,
  TrustAnchorStore,
  PREDICATE_TYPES,
  createBuildProvenanceStatement,
  createVerdictStatement,
  createSbomStatement,
  createSupplyChainStatement,
  createReleaseAuthorizationStatement,
  createAttestationBundle,
  normalizeSubjects,
  buildProvenance,
  checkHermeticBuild,
  computeArtifactDigest,
  extractLockfileDependencies,
  sanitizeEnvironment,
  SAFE_ENV_KEYS,
  probeRuntimeNetworkIsolation,
  createControlledNetworkProbe,
  publishToRekor,
  verifyTransparencyReceipt,
  createLocalTransparencyEntry,
  evaluateProvenanceRules,
  assessSlsaLevel,
  validateGatePolicy,
  resolveGatePolicy,
  evaluateGateDecision,
  verifyAssuranceArtifact,
  createEvidencePackage
} = gate;

describe('Castle Gate — Phase 3: Provenance, Attestations & Transparency Suite', () => {

  describe('1. DSSE & PAE Cryptographic Protocol', () => {
    it('should generate valid Pre-Authentication Encoding (PAE)', () => {
      const type = 'application/vnd.in-toto+json';
      const body = Buffer.from('{"hello":"world"}', 'utf8');
      const pae = createPAE(type, body);

      const expectedHeader = `DSSEv1 ${type.length} ${type} ${body.length} `;
      assert.ok(pae.toString('utf8').startsWith(expectedHeader));
      assert.strictEqual(pae.length, Buffer.byteLength(expectedHeader) + body.length);
    });

    it('should sign and verify DSSE envelope with Ed25519', () => {
      const keys = generateKeyPair();
      const statement = {
        _type: 'https://in-toto.io/Statement/v1',
        subject: [{ name: 'artifact.tgz', digest: { sha256: 'abc123' } }],
        predicateType: 'https://slsa.dev/provenance/v1',
        predicate: { builder: { id: 'test-builder' } }
      };

      const envelope = createDsseEnvelope(statement, keys.privateKeyPem);
      assert.strictEqual(envelope.payloadType, 'application/vnd.in-toto+json');
      assert.ok(Array.isArray(envelope.signatures));
      assert.strictEqual(envelope.signatures.length, 1);

      const verifyRes = verifyDsseEnvelope(envelope, keys.publicKeyPem);
      assert.strictEqual(verifyRes.valid, true);
      assert.strictEqual(verifyRes.statement._type, 'https://in-toto.io/Statement/v1');
      assert.strictEqual(verifyRes.statement.predicate.builder.id, 'test-builder');
    });

    it('should reject tampered DSSE envelope payload', () => {
      const keys = generateKeyPair();
      const statement = { _type: 'test', predicate: { ok: true } };
      const envelope = createDsseEnvelope(statement, keys.privateKeyPem);

      // Tamper with base64 payload
      const rawPayload = Buffer.from(envelope.payload, 'base64').toString('utf8');
      const tampered = rawPayload.replace('true', 'false');
      envelope.payload = Buffer.from(tampered, 'utf8').toString('base64');

      const verifyRes = verifyDsseEnvelope(envelope, keys.publicKeyPem);
      assert.strictEqual(verifyRes.valid, false);
      assert.ok(verifyRes.error.includes('tampered') || verifyRes.error.includes('failed'));
    });

    it('should reject DSSE envelope signed by different key', () => {
      const keysA = generateKeyPair();
      const keysB = generateKeyPair();
      const statement = { _type: 'test', predicate: { secret: 42 } };

      const envelope = createDsseEnvelope(statement, keysA.privateKeyPem);
      const verifyRes = verifyDsseEnvelope(envelope, keysB.publicKeyPem);

      assert.strictEqual(verifyRes.valid, false);
    });
  });

  describe('2. in-toto Statement v1 & Typed Predicates Factory', () => {
    it('should normalize subjects correctly', () => {
      const single = normalizeSubjects('my-artifact.tar.gz');
      assert.strictEqual(single.length, 1);
      assert.strictEqual(single[0].name, 'my-artifact.tar.gz');

      const objList = normalizeSubjects([
        { name: 'app.exe', sha256: 'deadbeef' },
        { name: 'lib.so', digest: { sha256: 'cafebabe' } }
      ]);
      assert.strictEqual(objList.length, 2);
      assert.strictEqual(objList[0].digest.sha256, 'deadbeef');
      assert.strictEqual(objList[1].digest.sha256, 'cafebabe');
    });

    it('should create valid 5 typed in-toto Statement v1 predicates', () => {
      const subjects = [{ name: 'target-pkg.tgz', digest: { sha256: 'a'.repeat(64) } }];

      // 1. Build Provenance
      const provStmt = createBuildProvenanceStatement(subjects, {
        buildDefinition: { buildType: 'https://slsa.dev/provenance/v1' }
      });
      assert.strictEqual(provStmt._type, 'https://in-toto.io/Statement/v1');
      assert.strictEqual(provStmt.predicateType, PREDICATE_TYPES.BUILD_PROVENANCE);

      // 2. Verdict
      const verdictStmt = createVerdictStatement(subjects, {
        decision_id: 'DEC-01',
        gate_level: 'C1',
        gate_state: 'PASSED'
      }, { summary: { cqs_display_score: 95.0, final_verdict: 'PASS_RELEASE' } });
      assert.strictEqual(verdictStmt.predicateType, PREDICATE_TYPES.VERDICT);
      assert.strictEqual(verdictStmt.predicate.gate_passed, true);
      assert.strictEqual(verdictStmt.predicate.cqs_metrics.display_score, 95.0);

      // 3. SBOM
      const sbomStmt = createSbomStatement(subjects, {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        components: [{ name: 'lodash', version: '4.17.21' }]
      });
      assert.strictEqual(sbomStmt.predicateType, PREDICATE_TYPES.SBOM);
      assert.strictEqual(sbomStmt.predicate.components_count, 1);

      // 4. Supply Chain
      const scStmt = createSupplyChainStatement(subjects, {}, {
        max_risk_priority_score: 45.0,
        p1_immediate_count: 0,
        cisa_kev_active_count: 0
      });
      assert.strictEqual(scStmt.predicateType, PREDICATE_TYPES.SUPPLY_CHAIN);
      assert.strictEqual(scStmt.predicate.risk_metrics.max_risk_priority_score, 45.0);

      // 5. Authorization
      const authStmt = createReleaseAuthorizationStatement(subjects, {
        gate_state: 'PASSED',
        reviewers: [
          { identity: 'alice@grupocastillo.com', decision: 'APPROVED' },
          { identity: 'bob@grupocastillo.com', decision: 'APPROVED' }
        ]
      });
      assert.strictEqual(authStmt.predicateType, PREDICATE_TYPES.AUTHORIZATION);
      assert.strictEqual(authStmt.predicate.two_person_review_satisfied, true);
    });

    it('should generate complete Attestation Bundle with signed envelopes', () => {
      const keys = generateKeyPair();
      const subjects = [{ name: 'bundle.tgz', digest: { sha256: 'b'.repeat(64) } }];

      const bundle = createAttestationBundle(subjects, {
        provenance: { buildDefinition: {} },
        gateDecision: { gate_state: 'PASSED', gate_level: 'C1' },
        cqsResult: { summary: { final_verdict: 'PASS_RELEASE' } },
        sbom: { bomFormat: 'CycloneDX' },
        supplyChainSummary: { max_risk_priority_score: 10.0 }
      }, keys.privateKeyPem);

      assert.strictEqual(bundle.is_signed, true);
      assert.ok(bundle.envelopes.length >= 4);
      assert.ok(bundle.statements.length >= 4);

      // Verify each envelope
      for (const env of bundle.envelopes) {
        const v = verifyDsseEnvelope(env, keys.publicKeyPem);
        assert.strictEqual(v.valid, true);
      }
    });
  });

  describe('3. Build Provenance & Hermeticity Analysis', () => {
    it('should sanitize environment variables and omit secrets', () => {
      const dirtyEnv = {
        CI: 'true',
        GITHUB_ACTIONS: 'true',
        NODE_ENV: 'test',
        AWS_SECRET_ACCESS_KEY: 'SUPER_SECRET',
        GITHUB_TOKEN: 'ghp_secretToken',
        DATABASE_PASSWORD: 'Password123'
      };

      const cleanEnv = sanitizeEnvironment(dirtyEnv);
      assert.strictEqual(cleanEnv.CI, 'true');
      assert.strictEqual(cleanEnv.GITHUB_ACTIONS, 'true');
      assert.strictEqual(cleanEnv.NODE_ENV, 'test');
      assert.strictEqual(cleanEnv.AWS_SECRET_ACCESS_KEY, undefined);
      assert.strictEqual(cleanEnv.GITHUB_TOKEN, undefined);
      assert.strictEqual(cleanEnv.DATABASE_PASSWORD, undefined);
    });

    it('should compute artifact digest for physical files', () => {
      const tempFile = path.join(os.tmpdir(), `test-art-${Date.now()}.bin`);
      fs.writeFileSync(tempFile, 'BINARY_BUILD_CONTENT_SAMPLE');

      try {
        const digest = computeArtifactDigest(tempFile);
        assert.strictEqual(digest.name, path.basename(tempFile));
        assert.ok(digest.digest.sha256);
        assert.ok(digest.digest.sha512);
        assert.strictEqual(digest.size_bytes, 27);
      } finally {
        if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile);
      }
    });

    it('should evaluate hermetic build separating pinned lockfile, network isolation and reproducibility', () => {
      const mockDir = path.join(os.tmpdir(), `hermetic-test-${Date.now()}`);
      fs.mkdirSync(mockDir, { recursive: true });

      try {
        // 1. Without lockfile -> not hermetic
        const noLock = checkHermeticBuild(mockDir);
        assert.strictEqual(noLock.hermetic, false);
        assert.strictEqual(noLock.target_build_hermetic, false);
        assert.strictEqual(noLock.lockfile_present, false);
        assert.strictEqual(noLock.hermeticity_status, 'LOCKFILE_MISSING');

        // Setup mock package-lock.json with pinned dependencies
        const mockLock = {
          name: 'mock',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            'node_modules/dep-a': {
              version: '1.0.0',
              integrity: 'sha512-' + Buffer.from('hashA'.repeat(12)).toString('base64'),
              resolved: 'https://registry.npmjs.org/dep-a'
            }
          }
        };
        fs.writeFileSync(path.join(mockDir, 'package-lock.json'), JSON.stringify(mockLock));

        // 2. Caller boolean network_isolation = true without evidence -> strictly CLAIMED, target_build_hermetic = false
        const claimedBuild = checkHermeticBuild(mockDir, { network_isolation: true, reproducible: true });
        assert.strictEqual(claimedBuild.dependencies_pinned, true);
        assert.strictEqual(claimedBuild.lockfile_integrity_valid, true);
        assert.strictEqual(claimedBuild.network_isolation_status, 'CLAIMED');
        assert.strictEqual(claimedBuild.network_isolation_attested, false);
        assert.strictEqual(claimedBuild.network_isolation_verified, false);
        assert.strictEqual(claimedBuild.target_build_hermetic, false);
        assert.strictEqual(claimedBuild.hermetic, false);
        assert.strictEqual(claimedBuild.hermeticity_status, 'HERMETICITY_PARTIAL');
        assert.strictEqual(claimedBuild.reproducibility_status, 'CLAIMED');
        assert.strictEqual(claimedBuild.reproducible_output_confirmed, false);

        // 3. Metadata claim with unauthenticated verified: true -> strictly CLAIMED (NOT ATTESTED — no crypto)
        const unverifiedClaim = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            source: 'CONTAINER_NETWORK_NONE',
            verified: true
          }
        });
        assert.strictEqual(unverifiedClaim.network_isolation_status, 'CLAIMED');
        assert.strictEqual(unverifiedClaim.network_isolation_verified, false);
        assert.strictEqual(unverifiedClaim.target_build_hermetic, false);
        assert.strictEqual(unverifiedClaim.hermeticity_status, 'HERMETICITY_PARTIAL');

        // 4. Caller boolean network_isolation_verified: true alone -> strictly CLAIMED, NOT VERIFIED
        const callerBoolOnly = checkHermeticBuild(mockDir, { network_isolation_verified: true });
        assert.strictEqual(callerBoolOnly.network_isolation_status, 'CLAIMED');
        assert.strictEqual(callerBoolOnly.network_isolation_verified, false);

        // 5. Platform metadata without cryptographic authentication -> CLAIMED (NOT ATTESTED)
        const attestedBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            source: 'CI_PLATFORM_PROVENANCE',
            runner_id: 'github-hosted-runner-iso-01',
            attestation: 'urn:castlegate:attestation:network-isolation:v1'
          },
          reproducibility_evidence: {
            recipe: 'deterministic-build-v1'
          }
        });
        assert.strictEqual(attestedBuild.dependencies_pinned, true);
        assert.strictEqual(attestedBuild.network_isolation_status, 'CLAIMED');
        assert.strictEqual(attestedBuild.network_isolation_attested, false);
        assert.strictEqual(attestedBuild.network_isolation_verified, false);
        assert.strictEqual(attestedBuild.target_build_hermetic, false);
        assert.strictEqual(attestedBuild.hermeticity_status, 'HERMETICITY_PARTIAL');
        assert.strictEqual(attestedBuild.reproducibility_status, 'CLAIMED');
        assert.strictEqual(attestedBuild.reproducible_output_confirmed, false);

        // Setup cryptographic keys and TrustAnchorStore for DSSE tests
        const testKeys = generateKeyPair();
        const testKeyId = deriveKeyId(testKeys.publicKeyPem);
        const testTrustStore = new TrustAnchorStore([
          {
            key_id: testKeyId,
            public_key_pem: testKeys.publicKeyPem,
            identity: { name: 'Official CI Builder Anchor' }
          }
        ]);
        const isolationStmt = {
          _type: 'https://in-toto.io/Statement/v1',
          subject: [{ name: 'bundle.tgz', digest: { sha256: 'a'.repeat(64) } }],
          predicateType: 'https://castlegate.grupocastillo.com/network-isolation/v1',
          predicate: { network_isolated: true, hermetic: true }
        };

        // 6. Cryptographic DSSE envelope with tampered signature -> INVALID_SIGNATURE / HERMETICITY_UNTRUSTED
        const tamperedEnv = createDsseEnvelope(isolationStmt, testKeys.privateKeyPem, { keyId: testKeyId });
        tamperedEnv.payload = Buffer.from('{"tampered":true}').toString('base64');
        const invalidSigBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: tamperedEnv },
          trustAnchorStore: testTrustStore
        });
        assert.strictEqual(invalidSigBuild.network_isolation_status, 'INVALID_SIGNATURE');
        assert.strictEqual(invalidSigBuild.network_isolation_attested, false);
        assert.strictEqual(invalidSigBuild.network_isolation_verified, false);
        assert.strictEqual(invalidSigBuild.hermeticity_status, 'HERMETICITY_UNTRUSTED');

        // 7. Cryptographic DSSE envelope with revoked signer -> REVOKED_SIGNER / HERMETICITY_UNTRUSTED
        const validEnv = createDsseEnvelope(isolationStmt, testKeys.privateKeyPem, { keyId: testKeyId });
        const revManifest = {
          schema_version: '1.0.0-revocation',
          manifest_id: 'REVOCATIONS-TEST',
          authority: 'Grupo Castillo Security Governance',
          issued_at: new Date().toISOString(),
          revocations: [{ key_id: testKeyId, status: 'REVOKED', revocation_reason: 'KEY_COMPROMISE' }]
        };
        const revokedSignerBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: validEnv },
          trustAnchorStore: testTrustStore,
          revocationManifest: revManifest
        });
        assert.strictEqual(revokedSignerBuild.network_isolation_status, 'REVOKED_SIGNER');
        assert.strictEqual(revokedSignerBuild.network_isolation_attested, false);
        assert.strictEqual(revokedSignerBuild.network_isolation_verified, false);
        assert.strictEqual(revokedSignerBuild.hermeticity_status, 'HERMETICITY_UNTRUSTED');

        // 8. Cryptographic DSSE envelope with valid signature & trusted anchor -> ATTESTED (NOT VERIFIED)
        //    A trusted authority attests network isolation, but Castle Gate has not directly verified the fact.
        const verifiedDsseBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: validEnv },
          trustAnchorStore: testTrustStore
        });
        assert.strictEqual(verifiedDsseBuild.network_isolation_status, 'ATTESTED');
        assert.strictEqual(verifiedDsseBuild.network_isolation_attested, true);
        assert.strictEqual(verifiedDsseBuild.network_isolation_verified, false);
        assert.strictEqual(verifiedDsseBuild.hermeticity_status, 'HERMETICITY_ATTESTED');

        // 8b. DSSE envelope present but NO trust anchor or public key -> CLAIMED (NOT ATTESTED)
        //     An unverifiable signature cannot be treated as authenticated.
        const dsseNoTrustBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: validEnv }
          // NO trustAnchorStore, NO publicKeyPem
        });
        assert.strictEqual(dsseNoTrustBuild.network_isolation_status, 'CLAIMED');
        assert.strictEqual(dsseNoTrustBuild.network_isolation_attested, false);
        assert.strictEqual(dsseNoTrustBuild.network_isolation_verified, false);

        // 9. Caller-provided technical_proof object -> CLAIMED (NOT VERIFIED)
        //    A caller can fabricate any JSON object; it is NOT direct evidence.
        const directTechBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            technical_proof: { container_network: { NetworkMode: 'none' } }
          }
        });
        assert.strictEqual(directTechBuild.network_isolation_status, 'CLAIMED');
        assert.strictEqual(directTechBuild.network_isolation_verified, false);

        // 9b. Castle Gate controlled internal probe -> CURRENT_RUNTIME_VERIFIED, but UNBOUND build isolation
        //     Only probes created via createControlledNetworkProbe() have the non-serializable Symbol token.
        //     Without build execution binding, target_build_hermetic remains FALSE.
        const controlledProbeBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            technical_proof: createControlledNetworkProbe({
              container_network: { NetworkMode: 'none' }
            })
          }
        });
        assert.strictEqual(controlledProbeBuild.network_isolation_status, 'VERIFIED');
        assert.strictEqual(controlledProbeBuild.network_isolation_verified, true);
        assert.strictEqual(controlledProbeBuild.network_isolation_attested, true);
        assert.strictEqual(controlledProbeBuild.current_runtime_network_isolation_verified, true);
        assert.strictEqual(controlledProbeBuild.current_runtime_network_isolation_status, 'CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED');
        assert.strictEqual(controlledProbeBuild.target_build_network_isolation_verified, false);
        assert.strictEqual(controlledProbeBuild.target_build_network_isolation_status, 'CURRENT_RUNTIME_ONLY_UNBOUND');
        assert.strictEqual(controlledProbeBuild.target_build_hermetic, false);
        assert.strictEqual(controlledProbeBuild.hermeticity_status, 'HERMETICITY_PARTIAL');

        // 9c. Container inspect file from disk without authenticated build binding -> OBSERVED_METADATA / CLAIMED
        const tempInspect = path.join(mockDir, 'container-inspect.json');
        fs.writeFileSync(tempInspect, JSON.stringify([{
          Id: 'cnt-1234567890abcdef',
          HostConfig: { NetworkMode: 'none' }
        }]));
        const inspectBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            technical_proof: probeRuntimeNetworkIsolation({
              containerInspectPath: tempInspect
            })
          }
        });
        assert.strictEqual(inspectBuild.current_runtime_network_isolation_status, 'OBSERVED_METADATA');
        assert.strictEqual(inspectBuild.target_build_network_isolation_status, 'CLAIMED');
        assert.strictEqual(inspectBuild.target_build_network_isolation_verified, false);
        assert.strictEqual(inspectBuild.target_build_hermetic, false);

        // 10. Reproducibility comparison_passed: true without digests -> strictly CLAIMED, NOT VERIFIED
        const repClaimedBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: validEnv },
          trustAnchorStore: testTrustStore,
          reproducibility_evidence: { comparison_passed: true }
        });
        assert.strictEqual(repClaimedBuild.reproducibility_status, 'CLAIMED');
        assert.strictEqual(repClaimedBuild.reproducible_output_confirmed, false);
        assert.strictEqual(repClaimedBuild.target_build_hermetic, false); // Because reproducibility was claimed without verification

        // 11. Reproducibility artifact A SHA != artifact B SHA -> NOT_VERIFIED
        const repMismatchBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: validEnv },
          trustAnchorStore: testTrustStore,
          reproducibility_evidence: {
            artifact_a_digest: 'a'.repeat(64),
            artifact_b_digest: 'b'.repeat(64)
          }
        });
        assert.strictEqual(repMismatchBuild.reproducibility_status, 'NOT_VERIFIED');
        assert.strictEqual(repMismatchBuild.reproducible_output_confirmed, false);
        assert.strictEqual(repMismatchBuild.target_build_hermetic, false);

        // 12. Reproducibility physical file digest mismatch -> NOT_VERIFIED
        const tempOut = path.join(mockDir, 'output.bin');
        fs.writeFileSync(tempOut, 'PAYLOAD_SAMPLE_123');
        const repPhysMismatch = checkHermeticBuild(mockDir, {
          network_isolation_evidence: { dsse_envelope: validEnv },
          trustAnchorStore: testTrustStore,
          reproducibility_evidence: {
            artifact_a_digest: 'f'.repeat(64),
            artifact_b_digest: 'f'.repeat(64),
            physical_artifact_path: tempOut
          }
        });
        assert.strictEqual(repPhysMismatch.reproducibility_status, 'NOT_VERIFIED');
        assert.strictEqual(repPhysMismatch.reproducible_output_confirmed, false);

        // 12b. Reproducibility with caller-declared matching digests but NO physical file -> CLAIMED (NOT VERIFIED)
        const repCallerDigestsBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            technical_proof: createControlledNetworkProbe({
              container_network: { NetworkMode: 'none' }
            })
          },
          reproducibility_evidence: {
            artifact_a_digest: 'a'.repeat(64),
            artifact_b_digest: 'a'.repeat(64)
            // NO physical_artifact_path — Castle Gate cannot independently verify
          }
        });
        assert.strictEqual(repCallerDigestsBuild.reproducibility_status, 'CLAIMED');
        assert.strictEqual(repCallerDigestsBuild.reproducible_output_confirmed, false);
        assert.strictEqual(repCallerDigestsBuild.network_isolation_status, 'VERIFIED');
        assert.strictEqual(repCallerDigestsBuild.target_build_hermetic, false); // reproducibility is CLAIMED

        // 13. Full Verified Hermetic Build: Pinned deps + Bound controlled probe (TARGET_BUILD_VERIFIED) + Physical file hash match (VERIFIED)
        const realDigest = crypto.createHash('sha256').update('PAYLOAD_SAMPLE_123').digest('hex');
        const fullyVerifiedBuild = checkHermeticBuild(mockDir, {
          network_isolation_evidence: {
            technical_proof: createControlledNetworkProbe({
              container_network: { NetworkMode: 'none' }
            })
          },
          build_binding: {
            invocation_id: 'inv-build-001',
            builder_id: 'https://castlegate.grupocastillo.com/builders/hermetic-sandbox',
            artifact_digest: realDigest,
            bound: true,
            controlled_sandbox: true,
            policy_immutable: true,
            environment_lifecycle: {
              created_by: 'CASTLE_GATE',
              environment_id_start: 'isolated-sandbox-01',
              environment_id_end: 'isolated-sandbox-01',
              network_policy: 'NONE',
              network_policy_immutable: true,
              policy_changed_during_build: false
            }
          },
          reproducibility_evidence: {
            artifact_a_digest: realDigest,
            artifact_b_digest: realDigest,
            physical_artifact_path: tempOut
          }
        });
        assert.strictEqual(fullyVerifiedBuild.dependencies_pinned, true);
        assert.strictEqual(fullyVerifiedBuild.current_runtime_network_isolation_verified, true);
        assert.strictEqual(fullyVerifiedBuild.target_build_network_isolation_verified, true);
        assert.strictEqual(fullyVerifiedBuild.target_build_network_isolation_status, 'TARGET_BUILD_NETWORK_ISOLATION_VERIFIED');
        assert.strictEqual(fullyVerifiedBuild.network_isolation_status, 'VERIFIED');
        assert.strictEqual(fullyVerifiedBuild.network_isolation_attested, true);
        assert.strictEqual(fullyVerifiedBuild.network_isolation_verified, true);
        assert.strictEqual(fullyVerifiedBuild.reproducibility_status, 'VERIFIED');
        assert.strictEqual(fullyVerifiedBuild.reproducible_output_confirmed, true);
        assert.strictEqual(fullyVerifiedBuild.target_build_hermetic, true);
        assert.strictEqual(fullyVerifiedBuild.hermetic, true);
        assert.strictEqual(fullyVerifiedBuild.hermeticity_status, 'HERMETIC_VERIFIED');
      } finally {
        fs.rmSync(mockDir, { recursive: true, force: true });
      }
    });

    it('should build SLSA Provenance v1.0 structure deterministically', () => {
      const prov = buildProvenance('.', {
        builderId: 'https://castlegate.grupocastillo.com/builders/test',
        entrypoint: 'npm test',
        hermetic: true
      });

      assert.strictEqual(prov.buildDefinition.buildType, 'https://castlegate.grupocastillo.com/build-types/node/v1');
      assert.strictEqual(prov.buildDefinition.externalParameters.entrypoint, 'npm test');
      assert.strictEqual(prov.runDetails.builder.id, 'https://castlegate.grupocastillo.com/builders/test');
      assert.ok(prov.buildDefinition.internalParameters.sanitized_env);
    });
  });

  describe('4. Transparency Log & Rekor Client (Offline & Online)', () => {
    it('should record local Merkle ledger entry in offline mode', () => {
      const dsse = {
        payloadType: 'application/vnd.in-toto+json',
        payload: Buffer.from('{"statement":1}').toString('base64'),
        signatures: [{ keyid: 'key-1', sig: 'sig-1' }]
      };

      const localEntry = createLocalTransparencyEntry(dsse);
      assert.strictEqual(localEntry.mode, 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER');
      assert.strictEqual(localEntry.verification_depth, 'LOCAL_MERKLE_LEDGER_HASH_VERIFIED');
      assert.strictEqual(localEntry.success, true);
      assert.ok(localEntry.entry_uuid.startsWith('local-'));
      assert.ok(localEntry.merkle_root);
      assert.ok(localEntry.inclusion_proof);
    });

    it('should publish to local ledger when offline flag is true in publishToRekor', async () => {
      const dsse = {
        payloadType: 'application/vnd.in-toto+json',
        payload: 'dGVzdA==',
        signatures: [{ keyid: 'key-2', sig: 'sig-2' }]
      };

      const res = await publishToRekor(dsse, { offline: true });
      assert.strictEqual(res.mode, 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER');
      assert.strictEqual(res.verification_depth, 'LOCAL_MERKLE_LEDGER_HASH_VERIFIED');
      assert.strictEqual(res.success, true);
    });

    it('should verify transparency receipt offline distinguishing local ledger hash vs public log structural validation', () => {
      // 1. Local append-only evidence ledger with log_index = 0
      const localReceipt = {
        mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
        log_index: 0,
        entry_uuid: 'local-abc1234567890',
        merkle_root: 'root-hash'
      };

      const localVerif = verifyTransparencyReceipt(localReceipt, {});
      assert.strictEqual(localVerif.valid, true);
      assert.strictEqual(localVerif.verification_depth, 'LOCAL_MERKLE_LEDGER_HASH_VERIFIED');
      assert.ok(localVerif.details.includes('Offline local Merkle ledger verified'));

      // 2. Public Rekor transparency log receipt -> STRUCTURAL_RECEIPT_VALIDATION
      const rekorReceipt = {
        mode: 'PUBLIC_TRANSPARENCY_LOG',
        log_index: 1042,
        entry_uuid: 'rekor-uuid-987654321',
        inclusion_proof: {
          log_index: 1042,
          tree_size: 5000,
          root_hash: 'rek-root'
        }
      };

      const rekorVerif = verifyTransparencyReceipt(rekorReceipt, {});
      assert.strictEqual(rekorVerif.valid, true);
      assert.strictEqual(rekorVerif.verification_depth, 'STRUCTURAL_RECEIPT_VALIDATION');
      assert.ok(rekorVerif.details.includes('STRUCTURAL_RECEIPT_VALIDATION'));
    });

    it('should reject malformed transparency receipts and tampered proofs', () => {
      // Missing required fields
      assert.strictEqual(verifyTransparencyReceipt(null, {}).valid, false);
      assert.strictEqual(verifyTransparencyReceipt('string', {}).valid, false);
      assert.strictEqual(verifyTransparencyReceipt({ mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER' }, {}).valid, false);

      // Negative log index
      assert.strictEqual(verifyTransparencyReceipt({
        mode: 'LOCAL_APPEND_ONLY_EVIDENCE_LEDGER',
        log_index: -1,
        entry_uuid: 'u',
        merkle_root: 'r'
      }, {}).valid, false);

      // Malformed inclusion proof where tree_size <= log_index
      const badProofReceipt = {
        mode: 'PUBLIC_TRANSPARENCY_LOG',
        log_index: 500,
        entry_uuid: 'uuid-proof-fail',
        inclusion_proof: {
          tree_size: 100 // smaller than index -> impossible/malformed
        }
      };
      const proofRes = verifyTransparencyReceipt(badProofReceipt, {});
      assert.strictEqual(proofRes.valid, false);
      assert.ok(proofRes.details.includes('Malformed Rekor inclusion proof'));

      // Unrecognized mode
      assert.strictEqual(verifyTransparencyReceipt({ mode: 'ROGUE_LOG_MODE' }, {}).valid, false);
    });
  });

  describe('5. Policy Validation for Provenance Rules', () => {
    it('should validate policy with provenance_rules cleanly', () => {
      const samplePolicy = {
        level: 'C1',
        name: 'Assurance Level 1',
        intended_scope: 'Unit test',
        risk_profile: 'LOW',
        policy_version: '1.3.0',
        required_controls: 'UNSPECIFIED',
        required_domains: 'UNSPECIFIED',
        required_evidence_types: 'UNSPECIFIED',
        minimum_cqs_score: 80.0,
        mandatory_gate_breakers: 'UNSPECIFIED',
        allow_unexecuted_controls: false,
        allow_conditional_approval: false,
        approval_roles_required: 'UNSPECIFIED',
        remediation_window_hours: 24,
        post_verification_required: false,
        governance_status: 'RATIFIED',
        decision_reference: 'DEC-01',
        provenance_rules: {
          require_build_provenance: true,
          require_signed_attestation: true,
          min_slsa_level: 2,
          require_hermetic_build: false
        }
      };

      const val = validateGatePolicy(samplePolicy);
      assert.strictEqual(val.valid, true);
      assert.strictEqual(val.errors.length, 0);
    });

    it('should reject invalid min_slsa_level in provenance_rules', () => {
      const badPolicy = {
        level: 'C1',
        name: 'Test',
        intended_scope: 'Test',
        risk_profile: 'LOW',
        policy_version: '1.3.0',
        required_controls: 'UNSPECIFIED',
        required_domains: 'UNSPECIFIED',
        required_evidence_types: 'UNSPECIFIED',
        minimum_cqs_score: 80.0,
        mandatory_gate_breakers: 'UNSPECIFIED',
        allow_unexecuted_controls: false,
        allow_conditional_approval: false,
        approval_roles_required: 'UNSPECIFIED',
        remediation_window_hours: 24,
        post_verification_required: false,
        governance_status: 'RATIFIED',
        decision_reference: 'DEC-01',
        provenance_rules: {
          min_slsa_level: 5 // Invalid: must be 1..3
        }
      };

      const val = validateGatePolicy(badPolicy);
      assert.strictEqual(val.valid, false);
      assert.ok(val.errors.some(e => e.includes('min_slsa_level')));
    });
  });

  describe('6. Provenance Policy Evaluator (policy/provenance-evaluator.js)', () => {
    it('should pass cleanly when all provenance rules are satisfied', () => {
      const rules = {
        require_build_provenance: true,
        require_signed_attestation: true,
        require_hermetic_build: true
      };

      const evidence = {
        provenance: { buildDefinition: {} },
        envelopes: [{ payloadType: 'app', signatures: [{ sig: 'xyz' }] }],
        hermetic_assessment: { hermetic: true }
      };

      const evalRes = evaluateProvenanceRules(rules, evidence);
      assert.strictEqual(evalRes.passed, true);
      assert.strictEqual(evalRes.violations.length, 0);
      assert.strictEqual(evalRes.summary.violations_count, 0);
    });

    it('should trigger PRV-BUILD-PROVENANCE-MISSING when provenance is required but missing', () => {
      const rules = { require_build_provenance: true };
      const evidence = {};

      const evalRes = evaluateProvenanceRules(rules, evidence);
      assert.strictEqual(evalRes.passed, false);
      assert.ok(evalRes.violations.some(v => v.code === 'PRV-BUILD-PROVENANCE-MISSING'));
    });

    it('should trigger PRV-SIGNATURE-MISSING when signed attestation is required but missing', () => {
      const rules = { require_signed_attestation: true };
      const evidence = { envelopes: [] };

      const evalRes = evaluateProvenanceRules(rules, evidence);
      assert.strictEqual(evalRes.passed, false);
      assert.ok(evalRes.violations.some(v => v.code === 'PRV-SIGNATURE-MISSING'));
    });

    it('should trigger PRV-BUILD-NOT-HERMETIC when hermetic build is required but failed', () => {
      const rules = { require_hermetic_build: true };
      const evidence = { hermetic_assessment: { hermetic: false, details: 'Unpinned deps' } };

      const evalRes = evaluateProvenanceRules(rules, evidence);
      assert.strictEqual(evalRes.passed, false);
      assert.ok(evalRes.violations.some(v => v.code === 'PRV-BUILD-NOT-HERMETIC'));
    });

    it('should trigger PRV-SLSA-LEVEL-DEFICIT when measured level is below requirement', () => {
      const rules = { min_slsa_level: 2 };
      const evidence = {
        buildDefinition: {},
        runDetails: { builder: { id: 'local-builder' } } // not hosted -> level 1
      };

      const measured = assessSlsaLevel(evidence);
      assert.strictEqual(measured, 1);

      const evalRes = evaluateProvenanceRules(rules, evidence);
      assert.strictEqual(evalRes.passed, false);
      assert.ok(evalRes.violations.some(v => v.code === 'PRV-SLSA-LEVEL-DEFICIT'));
    });
  });

  describe('7. Gate Decision Engine Step 3.6 Integration & Invariants', () => {
    // Complete evidence: an empty CQS result (domains: []) must never be PASSED (fail closed).
    const mockCqsPass = evidenceHelpers.completeCqsResult('EVAL-TEST-36');
    const scan_integrity = evidenceHelpers.completeScanIntegrity();

    it('should pass cleanly when CQS passes and provenance rules are omitted (No Accidental Enforcement)', () => {
      const decision = evaluateGateDecision({
        cqs_evaluation_result: mockCqsPass,
        gate_level: 'C1',
        scan_integrity
      });

      assert.strictEqual(decision.gate_state, 'PASSED');
      assert.strictEqual(decision.provenance_summary, null);
    });

    it('should block release when provenance rule override fails (Single Policy Authority)', () => {
      const policyOverride = {
        provenance_rules: {
          require_build_provenance: true
        }
      };

      const decision = evaluateGateDecision({
        cqs_evaluation_result: mockCqsPass,
        gate_level: 'C1',
        policy_override: policyOverride,
        scan_integrity,
        provenance_evidence: {} // Missing provenance
      });

      assert.strictEqual(decision.gate_state, 'BLOCKED');
      assert.ok(decision.blockers.some(b => b.code === 'PRV-BUILD-PROVENANCE-MISSING'));
      assert.ok(decision.provenance_summary);
      assert.strictEqual(decision.provenance_summary.violations_count, 1);
    });

    it('should strictly preserve Gate Breakers GB-01..GB-05 without adding new ones', () => {
      const cqsBreakerTriggered = {
        ...mockCqsPass,
        gate_breakers: {
          status: 'BLOCKED',
          evaluated_gates: [
            { code: 'GB-01', name: 'Critical Severity Security Vulnerability', triggered: true, details: 'Active CVE' }
          ]
        }
      };

      const decision = evaluateGateDecision({
        cqs_evaluation_result: cqsBreakerTriggered,
        gate_level: 'C1',
        scan_integrity
      });

      assert.strictEqual(decision.gate_state, 'BLOCKED');
      assert.strictEqual(decision.blockers[0].code, 'GB-01');
      assert.strictEqual(decision.blockers.filter(b => b.type === 'GATE_BREAKER').length, 1);
    });
  });

  describe('8. Independent Verifier (castle-verify) Subject & In-toto Verification', () => {
    it('should verify in-toto DSSE attestation and matching physical subject artifact', () => {
      const keys = generateKeyPair();
      const tempSubject = path.join(os.tmpdir(), `subject-verify-${Date.now()}.tgz`);
      fs.writeFileSync(tempSubject, 'COMPILATION_OUTPUT_PAYLOAD_TEST');

      const tempEnvelope = path.join(os.tmpdir(), `dsse-verify-${Date.now()}.json`);

      try {
        const subjectMeta = computeArtifactDigest(tempSubject);
        const statement = createInTotoStatement({
          subject: subjectMeta,
          predicateType: PREDICATE_TYPES.VERDICT,
          predicate: {
            gate_state: 'PASSED',
            cqs_score: 98.5
          }
        });

        const envelope = createDsseEnvelope(statement, keys.privateKeyPem);
        fs.writeFileSync(tempEnvelope, JSON.stringify(envelope, null, 2));

        // 1. Verify with matching subject
        const validRes = verifyAssuranceArtifact({
          artifactPath: tempEnvelope,
          artifactType: 'attestation',
          publicKeyPem: keys.publicKeyPem,
          subjectPath: tempSubject
        });

        assert.strictEqual(validRes.status, 'VALID');
        assert.ok(validRes.details.some(d => d.includes('Subject physical artifact integrity verified')));

        // 2. Tamper with physical subject -> must fail with mismatch
        fs.writeFileSync(tempSubject, 'TAMPERED_COMPILATION_OUTPUT');
        const invalidRes = verifyAssuranceArtifact({
          artifactPath: tempEnvelope,
          artifactType: 'attestation',
          publicKeyPem: keys.publicKeyPem,
          subjectPath: tempSubject
        });

        assert.strictEqual(invalidRes.status, 'INVALID');
        assert.ok(invalidRes.details.some(d => d.includes('Subject digest mismatch')));
      } finally {
        if (fs.existsSync(tempSubject)) fs.unlinkSync(tempSubject);
        if (fs.existsSync(tempEnvelope)) fs.unlinkSync(tempEnvelope);
      }
    });

    it('should verify offline transparency receipt in castle-verify', () => {
      const keys = generateKeyPair();
      const statement = createInTotoStatement({
        subjectName: 'offline-app',
        predicate: { test: true }
      });
      const envelope = createDsseEnvelope(statement, keys.privateKeyPem);

      const localReceipt = createLocalTransparencyEntry(envelope);
      const tempEnvelope = path.join(os.tmpdir(), `dsse-trans-${Date.now()}.json`);
      const tempReceipt = path.join(os.tmpdir(), `receipt-${Date.now()}.json`);

      try {
        fs.writeFileSync(tempEnvelope, JSON.stringify(envelope));
        fs.writeFileSync(tempReceipt, JSON.stringify(localReceipt));

        const res = verifyAssuranceArtifact({
          artifactPath: tempEnvelope,
          artifactType: 'attestation',
          publicKeyPem: keys.publicKeyPem,
          transparencyReceiptPath: tempReceipt
        });

        assert.strictEqual(res.status, 'VALID');
        assert.ok(res.details.some(d => d.includes('Transparency verification PASSED')));
      } finally {
        if (fs.existsSync(tempEnvelope)) fs.unlinkSync(tempEnvelope);
        if (fs.existsSync(tempReceipt)) fs.unlinkSync(tempReceipt);
      }
    });
  });

  describe('9. Evidence Package Backward Compatibility', () => {
    it('should create EvidencePackage with optional attestations and provenance_evidence without breaking schema', () => {
      const pkg = createEvidencePackage({
        project_id: 'backward-test',
        provenance_evidence: { hermetic: true },
        attestations: [{ type: 'dsse', data: 'mock' }]
      });

      assert.strictEqual(pkg.specification_version, '2.0.0-assurance');
      assert.ok(pkg.package_id.startsWith('EVP-'));
      assert.ok(pkg.provenance_evidence);
      assert.strictEqual(pkg.attestations.length, 1);
    });
  });

  describe('10. Temporal Network Isolation Coverage & Lifecycle Binding', () => {
    const mockDir = path.join(os.tmpdir(), `temporal-test-${Date.now()}`);

    const mockLock = {
      name: 'temporal-mock',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        'node_modules/dep-a': {
          version: '1.0.0',
          integrity: 'sha512-' + Buffer.from('hashA'.repeat(12)).toString('base64'),
          resolved: 'https://registry.npmjs.org/dep-a'
        }
      }
    };

    const tempArt = path.join(mockDir, 'test-artifact.bin');
    let artDigest;

    // Caso 1: probe aislado antes del build sin garantía durante ejecución -> POINT_OBSERVED -> NOT VERIFIED
    it('Caso 1: probe aislado antes del build -> BUILD_NETWORK_ISOLATION_POINT_OBSERVED, target_build_hermetic = false', () => {
      fs.mkdirSync(mockDir, { recursive: true });
      fs.writeFileSync(path.join(mockDir, 'package-lock.json'), JSON.stringify(mockLock));
      fs.writeFileSync(tempArt, 'CASO_1_PAYLOAD');
      artDigest = crypto.createHash('sha256').update('CASO_1_PAYLOAD').digest('hex');

      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        },
        build_binding: {
          build_id: 'build-c1',
          probe_timing: 'BEFORE_BUILD',
          artifact_digest: artDigest,
          bound: true
        }
      });

      assert.strictEqual(res.current_runtime_network_isolation_verified, true);
      assert.strictEqual(res.target_build_network_isolation_status, 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_temporal_coverage, 'POINT_IN_TIME_ONLY');
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_PARTIAL');
    });

    // Caso 2: probe aislado al final del build sin historial previo -> POINT_OBSERVED -> NOT VERIFIED
    it('Caso 2: probe aislado al final del build -> BUILD_NETWORK_ISOLATION_POINT_OBSERVED, target_build_hermetic = false', () => {
      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        },
        build_binding: {
          build_id: 'build-c2',
          probe_timing: 'AFTER_BUILD',
          artifact_digest: artDigest,
          bound: true
        }
      });

      assert.strictEqual(res.current_runtime_network_isolation_verified, true);
      assert.strictEqual(res.target_build_network_isolation_status, 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_temporal_coverage, 'POINT_IN_TIME_ONLY');
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_PARTIAL');
    });

    // Caso 3: probe aislado a mitad del build -> POINT_OBSERVED -> NOT VERIFIED
    it('Caso 3: probe aislado a mitad del build -> BUILD_NETWORK_ISOLATION_POINT_OBSERVED, target_build_hermetic = false', () => {
      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        },
        build_binding: {
          build_id: 'build-c3',
          probe_timing: 'MID_BUILD',
          artifact_digest: artDigest,
          bound: true
        }
      });

      assert.strictEqual(res.current_runtime_network_isolation_verified, true);
      assert.strictEqual(res.target_build_network_isolation_status, 'BUILD_NETWORK_ISOLATION_POINT_OBSERVED');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_temporal_coverage, 'POINT_IN_TIME_ONLY');
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_PARTIAL');
    });

    // Caso 4: sandbox creado por Castle Gate, network disabled antes del build, misma sandbox identity, policy no modificable, artifact producido dentro
    it('Caso 4: sandbox inmutable creado por Castle Gate cubriendo build completo -> TARGET_BUILD_NETWORK_ISOLATION_VERIFIED, target_build_hermetic = true', () => {
      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        },
        build_binding: {
          build_id: 'build-c4',
          artifact_digest: artDigest,
          bound: true,
          controlled_sandbox: true,
          policy_immutable: true,
          environment_lifecycle: {
            created_by: 'CASTLE_GATE',
            environment_id_start: 'sbx-iso-04',
            environment_id_end: 'sbx-iso-04',
            network_policy: 'NONE',
            network_policy_immutable: true,
            policy_changed_during_build: false
          }
        },
        reproducibility_evidence: {
          artifact_a_digest: artDigest,
          artifact_b_digest: artDigest,
          physical_artifact_path: tempArt
        }
      });

      assert.strictEqual(res.current_runtime_network_isolation_verified, true);
      assert.strictEqual(res.target_build_network_isolation_status, 'TARGET_BUILD_NETWORK_ISOLATION_VERIFIED');
      assert.strictEqual(res.target_build_network_isolation_verified, true);
      assert.strictEqual(res.target_build_temporal_coverage, 'INTERVAL_VERIFIED');
      assert.strictEqual(res.target_build_hermetic, true);
      assert.strictEqual(res.hermeticity_status, 'HERMETIC_VERIFIED');
    });

    // Caso 5: sandbox identity cambia durante build -> NOT VERIFIED
    it('Caso 5: sandbox identity muta durante el build -> ENVIRONMENT_IDENTITY_MUTATED, NOT VERIFIED', () => {
      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        },
        build_binding: {
          build_id: 'build-c5',
          artifact_digest: artDigest,
          bound: true,
          environment_lifecycle: {
            environment_id_start: 'sbx-iso-05-start',
            environment_id_end: 'sbx-iso-05-end-different'
          }
        }
      });

      assert.strictEqual(res.target_build_network_isolation_status, 'ENVIRONMENT_IDENTITY_MUTATED');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_NOT_VERIFIED');
    });

    // Caso 6: network policy cambia durante build -> NOT VERIFIED
    it('Caso 6: network policy muta o se viola durante el build -> NETWORK_POLICY_VIOLATED, NOT VERIFIED', () => {
      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        },
        build_binding: {
          build_id: 'build-c6',
          artifact_digest: artDigest,
          bound: true,
          environment_lifecycle: {
            environment_id_start: 'sbx-iso-06',
            environment_id_end: 'sbx-iso-06',
            policy_changed_during_build: true
          }
        }
      });

      assert.strictEqual(res.target_build_network_isolation_status, 'NETWORK_POLICY_VIOLATED');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_NOT_VERIFIED');
    });

    // Caso 7: trusted CI attestation cubre start/end + runner + artifact -> BUILD_NETWORK_ISOLATION_ATTESTED
    it('Caso 7: trusted CI attestation cubre intervalo y artefacto -> BUILD_NETWORK_ISOLATION_ATTESTED', () => {
      const keys = generateKeyPair();
      const keyId = deriveKeyId(keys.publicKeyPem);
      const trustStore = new TrustAnchorStore([{
        key_id: keyId,
        public_key_pem: keys.publicKeyPem,
        identity: { name: 'CI Isolation Provider' }
      }]);

      const stmt = {
        _type: 'https://in-toto.io/Statement/v1',
        subject: [{ name: 'test-artifact.bin', digest: { sha256: artDigest } }],
        predicateType: 'https://castlegate.grupocastillo.com/network-isolation/v1',
        predicate: {
          network_isolated: true,
          network_policy: 'NONE',
          build_id: 'build-c7',
          startedOn: '2026-09-06T10:00:00Z',
          finishedOn: '2026-09-06T10:05:00Z'
        }
      };
      const envelope = createDsseEnvelope(stmt, keys.privateKeyPem, { keyId });

      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: { dsse_envelope: envelope },
        trustAnchorStore: trustStore
      });

      assert.strictEqual(res.target_build_network_isolation_status, 'BUILD_NETWORK_ISOLATION_ATTESTED');
      assert.strictEqual(res.target_build_network_isolation_attested, true);
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_temporal_coverage, 'INTERVAL_ATTESTED');
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_ATTESTED');
    });

    // Caso 8: attestation firmada pero artifact digest mismatch -> INVALID / NOT VERIFIED
    it('Caso 8: attestation firmada pero artifact digest mismatch -> ARTIFACT_DIGEST_MISMATCH, NOT VERIFIED', () => {
      const keys = generateKeyPair();
      const keyId = deriveKeyId(keys.publicKeyPem);
      const trustStore = new TrustAnchorStore([{
        key_id: keyId,
        public_key_pem: keys.publicKeyPem,
        identity: { name: 'CI Isolation Provider' }
      }]);

      const stmt = {
        _type: 'https://in-toto.io/Statement/v1',
        subject: [{ name: 'test-artifact.bin', digest: { sha256: 'deadbeef'.repeat(8) } }], // Mismatch!
        predicateType: 'https://castlegate.grupocastillo.com/network-isolation/v1',
        predicate: { network_isolated: true }
      };
      const envelope = createDsseEnvelope(stmt, keys.privateKeyPem, { keyId });

      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: { dsse_envelope: envelope },
        trustAnchorStore: trustStore
      });

      assert.strictEqual(res.target_build_network_isolation_status, 'ARTIFACT_DIGEST_MISMATCH');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_network_isolation_attested, false);
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_NOT_VERIFIED');
    });

    // Caso 9: runtime actual aislado pero build histórico desconocido -> CURRENT_RUNTIME VERIFIED, TARGET BUILD UNVERIFIED
    it('Caso 9: runtime actual aislado sin build binding -> CURRENT_RUNTIME VERIFIED, TARGET BUILD UNVERIFIED (CURRENT_RUNTIME_ONLY_UNBOUND)', () => {
      const res = checkHermeticBuild(mockDir, {
        physical_artifact_path: tempArt,
        network_isolation_evidence: {
          technical_proof: createControlledNetworkProbe({
            container_network: { NetworkMode: 'none' }
          })
        }
        // NO build_binding
      });

      assert.strictEqual(res.current_runtime_network_isolation_status, 'CURRENT_RUNTIME_NETWORK_ISOLATION_VERIFIED');
      assert.strictEqual(res.current_runtime_network_isolation_verified, true);
      assert.strictEqual(res.target_build_network_isolation_status, 'CURRENT_RUNTIME_ONLY_UNBOUND');
      assert.strictEqual(res.target_build_network_isolation_verified, false);
      assert.strictEqual(res.target_build_temporal_coverage, 'POINT_IN_TIME_ONLY');
      assert.strictEqual(res.target_build_hermetic, false);
      assert.strictEqual(res.hermeticity_status, 'HERMETICITY_PARTIAL');

      // Cleanup
      try {
        fs.rmSync(mockDir, { recursive: true, force: true });
      } catch (e) {}
    });
  });

  describe('8. Post-GA Hotfix: Exact Commit Binding Suite', () => {
    it('test_certificate_binds_exact_evaluated_commit: certificate must bind exact evaluated commit and reject unspecified_sha or mismatch', () => {
      const mockDir = evidenceHelpers.makeCleanSourceDir('commit-bind-test-');
      const testCommitSha = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';

      // 1. Positive: when commit_sha is provided or resolved, both bound_evidence and release_certificate must match it
      // (clean source + complete evidence: an empty directory can no longer earn a certificate)
      const scanResult = evidenceHelpers.cleanCompleteScan(mockDir);
      // Verification is only meaningful for signed certificates checked against an operator key.
      const bindKeys = gate.generateKeyPair();
      const execution = gate.executeCastleGate({
        target_system: { name: 'bind-test-app', environment: 'production', source_dir: mockDir },
        gate_level: 'C1',
        commit_sha: testCommitSha,
        private_key_pem: bindKeys.privateKeyPem,
        raw_evidence: scanResult.raw_evidence,
        gate_evidence: scanResult.gate_evidence,
        detailed_findings: scanResult.detailed_findings
      });

      assert.ok(execution.release_certificate, 'Release certificate must be issued on clean pass');
      assert.strictEqual(execution.bound_evidence.target_system.commit_sha, testCommitSha, 'Bound evidence must have exact commit SHA');
      assert.strictEqual(execution.release_certificate.target_system.commit_sha, testCommitSha, 'Certificate must have exact commit SHA');
      assert.strictEqual(
        execution.release_certificate.target_system.commit_sha,
        execution.bound_evidence.target_system.commit_sha,
        'Certificate commit_sha must match bound_evidence commit_sha exactly'
      );
      assert.notStrictEqual(execution.release_certificate.target_system.commit_sha, 'unspecified_sha', 'Certificate must NOT contain unspecified_sha');
      assert.notStrictEqual(execution.release_certificate.target_system.commit_sha, 'UNSPECIFIED_COMMIT', 'Certificate must NOT contain UNSPECIFIED_COMMIT');

      // 2. Offline cryptographic verification must assert this commit successfully
      const certPath = path.join(mockDir, 'release-certificate.json');
      fs.writeFileSync(certPath, JSON.stringify(execution.release_certificate, null, 2), 'utf8');

      const verifyValid = gate.verifyAssuranceArtifact({
        artifactPath: certPath,
        publicKeyPem: bindKeys.publicKeyPem,
        expectedCommit: testCommitSha
      });
      assert.strictEqual(verifyValid.status, 'VALID', 'Certificate verification with matching expectedCommit must be VALID');
      assert.strictEqual(verifyValid.metadata.commit_sha, testCommitSha);

      // 3. Negative test: asserting any different commit must fail-closed as INVALID
      const verifyTampered = gate.verifyAssuranceArtifact({
        artifactPath: certPath,
        publicKeyPem: bindKeys.publicKeyPem,
        expectedCommit: 'ffffffffffffffffffffffffffffffffffffffff'
      });
      assert.strictEqual(verifyTampered.status, 'INVALID', 'Certificate verification with mismatching commit must fail-closed as INVALID');
      assert.ok(
        verifyTampered.details.some(d => d.includes('Commit SHA mismatch')),
        'Verification diagnostics must report Commit SHA mismatch'
      );

      // Cleanup
      try {
        fs.rmSync(mockDir, { recursive: true, force: true });
      } catch (e) {}
    });
  });
});

