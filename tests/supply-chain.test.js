/**
 * Castle Security & Quality Gate — Phase 2 Supply Chain Security Test Suite
 * 
 * Tests:
 * 1. EPSS Adapter (score, percentile, batch lookup, cache, offline)
 * 2. CISA KEV Adapter (catalog parsing, match detection, required action, ground truth)
 * 3. Risk Priority Calculator (mathematical bounds, determinism, P1..P4 categories)
 * 4. Container Adapter (digest pinning, root user, secrets in ENV/ARG, OS vuln ingestion)
 * 5. IaC Adapter (Dockerfile, Kubernetes privileged, GitHub Actions permissions/injection, Terraform ports)
 * 6. Supply Chain Evaluator (functional helper, SP-* rules, UNSPECIFIED tolerance)
 * 7. Gate Decision Engine Step 3.5 Integration (Single Policy Authority, zero impact on GB-01..GB-05)
 * 8. Continuous Reevaluation (state update without rebuild)
 * 9. Offline / Air-Gap Mode & Freshness (EVIDENCE_FRESH vs STALE vs UNAVAILABLE)
 */

import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

const gate = require('../castle-gate/index');
const { calculateRiskPriority, normalizeCvss, calculateContextFactor, PRIORITY_P1, PRIORITY_P2, PRIORITY_P3, PRIORITY_P4 } = require('../castle-gate/evidence/risk-priority-calculator');
const { SupplyChainCache, FRESHNESS_STATUS_FRESH, FRESHNESS_STATUS_STALE, FRESHNESS_STATUS_UNAVAILABLE } = require('../castle-gate/evidence/supply-chain-cache');
const { CisaKevAdapter } = require('../castle-gate/evidence/adapters/cisa-kev-adapter');
const { EpssAdapter } = require('../castle-gate/evidence/adapters/epss-adapter');
const { ContainerAdapter } = require('../castle-gate/evidence/adapters/container-adapter');
const { IacAdapter } = require('../castle-gate/evidence/adapters/iac-adapter');
const { evaluateSupplyChainRules } = require('../castle-gate/policy/supply-chain-evaluator');
const { evaluateGateDecision } = require('../castle-gate/engine/gate-decision-engine');
const { validateGatePolicy } = require('../castle-gate/policy/policy-validator');
const { resolveGatePolicy } = require('../castle-gate/policy/policy-resolver');
const { generateCycloneDxSbom } = require('../castle-gate/reports/sbom-generator');

describe('Castle Gate — Phase 2: Supply Chain Security Suite', () => {

  // ---------------------------------------------------------------------------
  // 1. RISK PRIORITY CALCULATOR
  // ---------------------------------------------------------------------------
  describe('1. Deterministic Risk Priority Calculator', () => {
    it('should normalize CVSS score correctly to [0.0, 1.0]', () => {
      assert.strictEqual(normalizeCvss(10.0), 1.0);
      assert.strictEqual(normalizeCvss(9.8), 0.98);
      assert.strictEqual(normalizeCvss(5.0), 0.5);
      assert.strictEqual(normalizeCvss(0.0), 0.0);
      assert.strictEqual(normalizeCvss('CRITICAL'), 1.0);
      assert.strictEqual(normalizeCvss('HIGH'), 0.8);
      assert.strictEqual(normalizeCvss('MEDIUM'), 0.5);
      assert.strictEqual(normalizeCvss('LOW'), 0.2);
    });

    it('should assign context factors correctly', () => {
      assert.strictEqual(calculateContextFactor({ scope: 'runtime', transitive: false }), 1.0);
      assert.strictEqual(calculateContextFactor({ scope: 'runtime', transitive: true }), 0.7);
      assert.strictEqual(calculateContextFactor({ scope: 'dev' }), 0.2);
      assert.strictEqual(calculateContextFactor({ scope: 'test' }), 0.2);
    });

    it('should guarantee P1_IMMEDIATE (>=85.0) when CVE is actively exploited in CISA KEV', () => {
      const res = calculateRiskPriority({
        cvss_score: 7.5,
        epss_score: 0.2,
        in_cisa_kev: true,
        context: { scope: 'runtime', transitive: false }
      });
      assert.strictEqual(res.category, PRIORITY_P1);
      assert.ok(res.score >= 85.0, `Score was ${res.score}, expected >= 85.0`);
    });

    it('should penalize devDependencies appropriately without elevating benign issues', () => {
      const devRes = calculateRiskPriority({
        cvss_score: 6.0,
        epss_score: 0.01,
        in_cisa_kev: false,
        context: { scope: 'dev' }
      });
      assert.ok(devRes.score < 40.0, `Score was ${devRes.score}, expected < 40.0`);
      assert.strictEqual(devRes.category, PRIORITY_P4);
    });

    it('should produce deterministic, reproducible scores', () => {
      const run1 = calculateRiskPriority({ cvss_score: 9.8, epss_score: 0.85, in_cisa_kev: false });
      const run2 = calculateRiskPriority({ cvss_score: 9.8, epss_score: 0.85, in_cisa_kev: false });
      assert.deepStrictEqual(run1, run2);
    });
  });

  // ---------------------------------------------------------------------------
  // 2. THREAT INTELLIGENCE CACHE & FRESHNESS
  // ---------------------------------------------------------------------------
  describe('2. Threat Intelligence Cache & Freshness', () => {
    it('should identify fresh evidence within 24h', () => {
      const cache = new SupplyChainCache();
      const freshStatus = cache.checkFreshness(new Date().toISOString(), 24);
      assert.strictEqual(freshStatus, FRESHNESS_STATUS_FRESH);
    });

    it('should identify stale evidence past max age', () => {
      const cache = new SupplyChainCache();
      const tenDaysAgo = new Date(Date.now() - 10 * 24 * 3600 * 1000).toISOString();
      const staleStatus = cache.checkFreshness(tenDaysAgo, 168); // 7 days max
      assert.strictEqual(staleStatus, FRESHNESS_STATUS_STALE);
    });

    it('should report UNAVAILABLE when timestamp is missing or malformed', () => {
      const cache = new SupplyChainCache();
      assert.strictEqual(cache.checkFreshness(null), FRESHNESS_STATUS_UNAVAILABLE);
      assert.strictEqual(cache.checkFreshness('not-a-date'), FRESHNESS_STATUS_UNAVAILABLE);
    });
  });

  // ---------------------------------------------------------------------------
  // 3. CISA KEV ADAPTER
  // ---------------------------------------------------------------------------
  describe('3. CISA KEV Adapter', () => {
    it('should populate catalog and accurately look up active CVEs', () => {
      const adapter = new CisaKevAdapter();
      adapter.populateFromCatalog({
        title: 'CISA KEV Test',
        vulnerabilities: [
          {
            cveID: 'CVE-2023-38606',
            vendorProject: 'Apple',
            product: 'iOS',
            dateAdded: '2023-07-24',
            requiredAction: 'Apply vendor updates.'
          }
        ]
      }, new Date().toISOString());

      const match = adapter.lookup('CVE-2023-38606');
      assert.strictEqual(match.in_kev, true);
      assert.strictEqual(match.cve_id, 'CVE-2023-38606');
      assert.strictEqual(match.vendor, 'Apple');
      assert.strictEqual(match.required_action, 'Apply vendor updates.');

      const nonMatch = adapter.lookup('CVE-2099-0001');
      assert.strictEqual(nonMatch.in_kev, false);
    });

    it('should parse findings and flag active KEV vulnerabilities', () => {
      const adapter = new CisaKevAdapter();
      adapter.populateFromCatalog({
        vulnerabilities: [{ cveID: 'CVE-2021-44228', requiredAction: 'Patch Log4Shell' }]
      }, new Date().toISOString());

      const res = adapter.parse([
        {
          rule_id: 'CVE-2021-44228',
          severity: 'CRITICAL',
          details: { id: 'CVE-2021-44228', package: 'log4j-core' }
        }
      ]);

      assert.strictEqual(res.adapter_status, 'FAIL');
      assert.strictEqual(res.kev_active_count, 1);
      assert.strictEqual(res.findings.length, 1);
      assert.strictEqual(res.findings[0].rule_id, 'CISA-KEV-CVE-2021-44228');
    });
  });

  // ---------------------------------------------------------------------------
  // 4. EPSS ADAPTER
  // ---------------------------------------------------------------------------
  describe('4. FIRST.org EPSS Adapter', () => {
    it('should populate from snapshot and retrieve scores in memory', async () => {
      const adapter = new EpssAdapter();
      adapter.populateFromSnapshot([
        { cve: 'CVE-2021-44228', epss: 0.975, percentile: 0.999 }
      ]);

      const scores = await adapter.lookupBatch(['CVE-2021-44228']);
      const entry = scores.get('CVE-2021-44228');
      assert.ok(entry, 'Expected entry for CVE-2021-44228');
      assert.strictEqual(entry.epss, 0.975);
      assert.strictEqual(entry.percentile, 0.999);
    });

    it('should provide conservative default in offline mode for unknown CVEs', async () => {
      const adapter = new EpssAdapter({ offline: true });
      const scores = await adapter.lookupBatch(['CVE-2099-9999'], { offline: true });
      const entry = scores.get('CVE-2099-9999');
      assert.ok(entry);
      assert.strictEqual(entry.epss, 0.001);
    });
  });

  // ---------------------------------------------------------------------------
  // 5. CONTAINER ADAPTER
  // ---------------------------------------------------------------------------
  describe('5. Container & Image Security Adapter', () => {
    it('should validate image reference and reject mutable tags', () => {
      const adapter = new ContainerAdapter();
      const mutableRes = adapter.validateImageReference('node:20-alpine');
      assert.strictEqual(mutableRes.pinned, false);

      const pinnedRes = adapter.validateImageReference('node@sha256:7c9e1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef');
      assert.strictEqual(pinnedRes.pinned, true);
    });

    it('should detect root user, missing digests, and secrets in Dockerfile', () => {
      const adapter = new ContainerAdapter();
      const dockerfile = `
FROM node:20
USER root
ENV DB_PASSWORD=mySuperSecretToken123
RUN curl http://example.com/install.sh | sh
      `;

      const findings = adapter.analyzeDockerfile(dockerfile);
      const ruleIds = findings.map(f => f.rule_id);

      assert.ok(ruleIds.includes('SP-CONT-DIGEST-MISSING'), 'Expected SP-CONT-DIGEST-MISSING');
      assert.ok(ruleIds.includes('SP-CONT-ROOT-USER'), 'Expected SP-CONT-ROOT-USER');
      assert.ok(ruleIds.includes('SP-CONT-SECRET-EXPOSURE'), 'Expected SP-CONT-SECRET-EXPOSURE');
      assert.ok(ruleIds.includes('SP-CONT-INSECURE-DOWNLOAD'), 'Expected SP-CONT-INSECURE-DOWNLOAD');
    });
  });

  // ---------------------------------------------------------------------------
  // 6. INFRASTRUCTURE AS CODE (IAC) ADAPTER
  // ---------------------------------------------------------------------------
  describe('6. Infrastructure as Code (IaC) Adapter', () => {
    it('should detect privileged containers in Kubernetes manifests', () => {
      const adapter = new IacAdapter();
      const k8sYaml = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-app
spec:
  template:
    spec:
      containers:
      - name: web
        image: nginx:latest
        securityContext:
          privileged: true
          allowPrivilegeEscalation: true
      hostNetwork: true
      `;

      const findings = adapter.scanKubernetesYaml(k8sYaml, 'k8s/deployment.yaml');
      const ruleIds = findings.map(f => f.rule_id);

      assert.ok(ruleIds.includes('SP-IAC-K8S-01'), 'Expected privileged container finding');
      assert.ok(ruleIds.includes('SP-IAC-K8S-02'), 'Expected privilege escalation finding');
      assert.ok(ruleIds.includes('SP-IAC-K8S-05'), 'Expected host network finding');
    });

    it('should detect write-all permissions and script injection in GitHub Actions', () => {
      const adapter = new IacAdapter();
      const ghaYaml = `
name: CI
on: pull_request
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4
    - uses: thirdparty/unpinned-action@v1
    - run: echo "PR title is \${{ github.event.pull_request.title }}"
      `;

      const findings = adapter.scanGitHubActionsYaml(ghaYaml, '.github/workflows/ci.yml');
      const ruleIds = findings.map(f => f.rule_id);

      assert.ok(ruleIds.includes('SP-IAC-GHA-01'), 'Expected write-all permissions finding');
      assert.ok(ruleIds.includes('SP-IAC-GHA-02'), 'Expected unpinned thirdparty action finding');
      assert.ok(ruleIds.includes('SP-IAC-GHA-03'), 'Expected script injection finding');
    });

    it('should detect open SSH ingress in Terraform', () => {
      const adapter = new IacAdapter();
      const tfCode = `
resource "aws_security_group" "allow_ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
      `;

      const findings = adapter.scanTerraformTf(tfCode, 'terraform/main.tf');
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].rule_id, 'SP-IAC-TF-01');
    });
  });

  // ---------------------------------------------------------------------------
  // 7. SUPPLY CHAIN EVALUATOR
  // ---------------------------------------------------------------------------
  describe('7. Supply Chain Evaluator (Functional Helper)', () => {
    it('should pass cleanly when no rules are violated', () => {
      const rules = {
        max_p1_cves: 0,
        block_cisa_kev_active: true
      };
      const evidence = {
        vulnerabilities: [
          { id: 'CVE-2023-1111', risk_priority: { score: 30.0, category: 'P4_LOW' }, cisa_kev: { in_kev: false } }
        ]
      };

      const result = evaluateSupplyChainRules(rules, evidence, { gate_level: 'C2' });
      assert.strictEqual(result.passed, true);
      assert.strictEqual(result.violations.length, 0);
      assert.strictEqual(result.summary.total_vulnerabilities, 1);
    });

    it('should trigger SP-KEV-EXPLOITED when active KEV vulnerability is found', () => {
      const rules = { block_cisa_kev_active: true };
      const evidence = {
        vulnerabilities: [
          { id: 'CVE-2023-38606', risk_priority: { score: 92.0, category: 'P1_IMMEDIATE' }, cisa_kev: { in_kev: true } }
        ]
      };

      const result = evaluateSupplyChainRules(rules, evidence, { gate_level: 'C4' });
      assert.strictEqual(result.passed, false);
      const kevViolation = result.violations.find(v => v.code === 'SP-KEV-EXPLOITED');
      assert.ok(kevViolation, 'Expected SP-KEV-EXPLOITED violation');
      assert.strictEqual(kevViolation.severity, 'CRITICAL');
    });

    it('should trigger SP-CVE-P1-MAX when P1 vulnerabilities exceed limit', () => {
      const rules = { max_p1_cves: 0 };
      const evidence = {
        vulnerabilities: [
          { id: 'CVE-2023-9999', risk_priority: { score: 88.0, category: 'P1_IMMEDIATE' } }
        ]
      };

      const result = evaluateSupplyChainRules(rules, evidence, { gate_level: 'C3' });
      assert.strictEqual(result.passed, false);
      const p1Violation = result.violations.find(v => v.code === 'SP-CVE-P1-MAX');
      assert.ok(p1Violation);
    });

    it('should trigger SP-INTEL-STALE when required fresh intelligence is stale', () => {
      const rules = { require_fresh_intelligence: true };
      const evidence = {
        intelligence_sources: { freshness_status: 'EVIDENCE_STALE' }
      };

      const result = evaluateSupplyChainRules(rules, evidence, { gate_level: 'C5' });
      assert.strictEqual(result.passed, false);
      assert.ok(result.violations.some(v => v.code === 'SP-INTEL-STALE'));
    });
  });

  // ---------------------------------------------------------------------------
  // 8. POLICY VALIDATOR & RESOLVER
  // ---------------------------------------------------------------------------
  describe('8. Policy Validation & Resolution for Supply Chain Rules', () => {
    it('should validate supply_chain_rules with UNSPECIFIED values without error', () => {
      const policy = {
        level: 'C3',
        name: 'PROFESSIONAL',
        intended_scope: 'E-commerce',
        risk_profile: 'Medium',
        policy_version: '1.0.0',
        required_controls: [],
        required_domains: [],
        required_evidence_types: ['automated_test'],
        minimum_cqs_score: 80.0,
        mandatory_gate_breakers: ['GB-01', 'GB-02', 'GB-03', 'GB-04', 'GB-05'],
        allow_unexecuted_controls: false,
        allow_conditional_approval: true,
        approval_roles_required: ['release_manager'],
        remediation_window_hours: 48,
        post_verification_required: false,
        governance_status: 'FULLY_RATIFIED',
        decision_reference: 'BOARD_DECISION',
        supply_chain_rules: {
          max_risk_priority_score: 'UNSPECIFIED',
          max_p1_cves: 0,
          block_cisa_kev_active: true
        }
      };

      const val = validateGatePolicy(policy);
      assert.strictEqual(val.valid, true);
    });

    it('should reject invalid types in supply_chain_rules', () => {
      const policy = {
        level: 'C1',
        name: 'FOUNDATION',
        intended_scope: 'Basic',
        risk_profile: 'Low',
        policy_version: '1.0.0',
        required_controls: [],
        required_domains: [],
        required_evidence_types: ['automated_test'],
        minimum_cqs_score: 60.0,
        mandatory_gate_breakers: ['GB-01', 'GB-02', 'GB-03', 'GB-04', 'GB-05'],
        allow_unexecuted_controls: false,
        allow_conditional_approval: true,
        approval_roles_required: ['release_manager'],
        remediation_window_hours: 48,
        post_verification_required: false,
        governance_status: 'FULLY_RATIFIED',
        decision_reference: 'BOARD_DECISION',
        supply_chain_rules: {
          max_risk_priority_score: 'not-a-number'
        }
      };

      const val = validateGatePolicy(policy);
      assert.strictEqual(val.valid, false);
      assert.ok(val.errors.some(e => e.includes('max_risk_priority_score')));
    });
  });

  // ---------------------------------------------------------------------------
  // 9. GATE DECISION ENGINE (STEP 3.5 INTEGRATION)
  // ---------------------------------------------------------------------------
  describe('9. Gate Decision Engine Step 3.5 Integration', () => {
    const mockCqsPass = {
      specification_version: '1.1.0',
      evaluation_id: 'EVAL-TEST-001',
      summary: {
        final_verdict: 'PASS_RELEASE',
        cqs_raw_score: 95.0,
        cqs_display_score: 95.0,
        total_applicable_weight: 100,
        total_excluded_weight: 0,
        has_unexecuted_components: false
      },
      gate_breakers: { status: 'CLEARED', evaluated_gates: [] },
      domains: []
    };

    it('should pass cleanly when CQS passes and supply chain rules are satisfied', () => {
      const decision = evaluateGateDecision({
        cqs_evaluation_result: mockCqsPass,
        gate_level: 'C2',
        policy_override: {
          supply_chain_rules: { max_p1_cves: 0 }
        },
        supply_chain_evidence: {
          vulnerabilities: []
        }
      });

      assert.strictEqual(decision.gate_state, 'PASSED');
      assert.strictEqual(decision.blockers.length, 0);
      assert.ok(decision.supply_chain_summary);
    });

    it('should enforce Single Policy Authority and block when supply chain rule is violated', () => {
      const decision = evaluateGateDecision({
        cqs_evaluation_result: mockCqsPass,
        gate_level: 'C2',
        policy_override: {
          supply_chain_rules: { max_p1_cves: 0 }
        },
        supply_chain_evidence: {
          vulnerabilities: [
            { id: 'CVE-2023-TEST', risk_priority: { score: 90.0, category: 'P1_IMMEDIATE' } }
          ]
        }
      });

      assert.strictEqual(decision.gate_state, 'BLOCKED');
      assert.strictEqual(decision.blockers.length, 1);
      assert.strictEqual(decision.blockers[0].type, 'SUPPLY_CHAIN_POLICY_VIOLATION');
      assert.strictEqual(decision.blockers[0].code, 'SP-CVE-P1-MAX');
    });

    it('should strictly preserve Gate Breakers GB-01..GB-05 without mutation', () => {
      const mockCqsBreaker = {
        ...mockCqsPass,
        gate_breakers: {
          status: 'BLOCKED',
          evaluated_gates: [
            { code: 'GB-01', name: 'Insecure Transport', triggered: true, details: 'HTTP used' }
          ]
        }
      };

      const decision = evaluateGateDecision({
        cqs_evaluation_result: mockCqsBreaker,
        gate_level: 'C2',
        policy_override: {
          supply_chain_rules: { max_p1_cves: 0 }
        }
      });

      assert.strictEqual(decision.gate_state, 'BLOCKED');
      const gbBlocker = decision.blockers.find(b => b.code === 'GB-01');
      assert.ok(gbBlocker, 'Expected GB-01 blocker');
      assert.strictEqual(gbBlocker.severity, 'CRITICAL_RELEASE_VETO');
    });
  });

  // ---------------------------------------------------------------------------
  // 10. CYCLONEDX SBOM VULNERABILITY ENRICHMENT
  // ---------------------------------------------------------------------------
  describe('10. CycloneDX v1.5 SBOM Vulnerability Enrichment', () => {
    it('should export CycloneDX 1.5 with vulnerabilities, CVSS, EPSS and KEV ratings', () => {
      const targetDir = path.resolve('.');
      const sbom = generateCycloneDxSbom(targetDir, {
        projectName: 'test-project',
        vulnerabilities: [
          {
            id: 'CVE-2023-38606',
            package: 'example-dep',
            version: '1.0.0',
            cvss: { base_score: 8.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
            epss: { score: 0.85, percentile: 0.98 },
            cisa_kev: { in_kev: true },
            risk_priority: { score: 92.5, category: 'P1_IMMEDIATE' }
          }
        ]
      });

      assert.strictEqual(sbom.bomFormat, 'CycloneDX');
      assert.strictEqual(sbom.specVersion, '1.5');
      assert.ok(Array.isArray(sbom.vulnerabilities), 'Expected vulnerabilities array in SBOM');
      assert.strictEqual(sbom.vulnerabilities.length, 1);

      const v = sbom.vulnerabilities[0];
      assert.strictEqual(v.id, 'CVE-2023-38606');
      assert.strictEqual(v.ratings[0].score, 8.8);
      assert.ok(v.properties.some(p => p.name === 'castle:epss:score' && p.value === '0.85'));
      assert.ok(v.properties.some(p => p.name === 'castle:cisa_kev:in_kev' && p.value === 'true'));
      assert.ok(v.properties.some(p => p.name === 'castle:risk_priority:score' && p.value === '92.5'));
    });
  });
});
