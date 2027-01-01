/**
 * Castle Security & Quality Gate — CLI Reevaluation & Offline Integration Tests
 */

import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { runCli, parseArgs } = require('../castle-gate/cli/bin');
const gate = require('../castle-gate/index');
const helpers = require('./helpers/complete-evidence.cjs');
const { writeSignedPackage } = require('./helpers/reevaluation-package.cjs');

describe('Castle Gate — CLI Reevaluation & Offline Integration', () => {

  it('should parse new supply chain arguments accurately', () => {
    const args = parseArgs([
      'scan',
      '--image', 'node@sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
      '--iac-dir', './iac',
      '--offline',
      '--intel-dir', './snapshots',
      '--max-rps', '75.5',
      '--max-p1', '0',
      '--block-kev',
      '--max-epss', '0.6'
    ]);

    assert.strictEqual(args.command, 'scan');
    assert.strictEqual(args.imageRef, 'node@sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef');
    assert.strictEqual(args.iacDir, './iac');
    assert.strictEqual(args.offline, true);
    assert.strictEqual(args.intelDir, './snapshots');
    assert.strictEqual(args.maxRps, 75.5);
    assert.strictEqual(args.maxP1, 0);
    assert.strictEqual(args.blockKev, true);
    assert.strictEqual(args.maxEpss, 0.6);
  });

  it('should reevaluate existing evidence package and transition to BLOCKED when KEV zero-day appears', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-gate-reeval-'));
    const intelDir = path.join(tmpDir, 'intel');
    fs.mkdirSync(intelDir, { recursive: true });

    // 1. Create offline KEV snapshot with a new zero-day
    const mockKev = {
      title: 'CISA KEV Update',
      vulnerabilities: [
        {
          cveID: 'CVE-2026-9999',
          vendorProject: 'TestVendor',
          product: 'TestProduct',
          dateAdded: '2026-09-05',
          requiredAction: 'Immediate mitigation required'
        }
      ]
    };
    fs.writeFileSync(path.join(intelDir, 'cisa-kev.json'), JSON.stringify(mockKev));

    // 2. Create a SIGNED reevaluation package (as written by `scan --key`) that previously
    //    PASSED with complete evidence but contains CVE-2026-9999 (not yet in KEV at scan time).
    //    The package's own policy is ignored: policy comes only from the operator --level.
    const keys = gate.generateKeyPair();
    const pubPath = path.join(tmpDir, 'operator-public.pem');
    fs.writeFileSync(pubPath, keys.publicKeyPem);
    const packagePath = path.join(tmpDir, 'reevaluation-package.json');
    writeSignedPackage(packagePath, keys.privateKeyPem, {
      package_id: 'EVP-20260905-SAMPLE',
      supply_chain_evidence: helpers.completeSupplyChainEvidence({
        vulnerabilities: [
          {
            id: 'CVE-2026-9999',
            package: 'sample-lib',
            severity: 'HIGH',
            cisa_kev: { in_kev: false },
            risk_priority: { score: 55.0, category: 'P3_MEDIUM' }
          }
        ]
      })
    });

    // Sanity: before the zero-day enters KEV (empty catalog), the same signed package passes.
    const emptyIntel = path.join(tmpDir, 'intel-empty');
    fs.mkdirSync(emptyIntel, { recursive: true });
    fs.writeFileSync(path.join(emptyIntel, 'cisa-kev.json'), JSON.stringify({ title: 'CISA KEV', vulnerabilities: [] }));
    const quiet = console.log;
    const quietErr = console.error;
    console.log = () => {};
    console.error = () => {};
    let before;
    let exitCode;
    try {
      before = await runCli([
        'reevaluate', '--package', packagePath, '--level', 'C1', '--key', pubPath,
        '--offline', '--intel-dir', emptyIntel, '--json'
      ]);

      // 3. Execute reevaluate command with the KEV snapshot that now lists the CVE
      exitCode = await runCli([
        'reevaluate',
        '--package', packagePath,
        '--level', 'C1',
        '--key', pubPath,
        '--block-kev',
        '--offline',
        '--intel-dir', intelDir,
        '--json'
      ]);
    } finally {
      console.log = quiet;
      console.error = quietErr;
    }
    assert.strictEqual(before, 0);

    // Should return 1 because the package is now BLOCKED by the new active KEV zero-day!
    assert.strictEqual(exitCode, 1);

    // Clean up
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Fail closed: this package carries no CQS result and no scan-integrity evidence, so it can
  // no longer be authorized by reevaluation (previously an empty package defaulted to PASS).
  it('should not authorize reevaluation of a package without complete CQS and scan evidence', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-gate-reeval-clean-'));
    const packagePath = path.join(tmpDir, 'evidence-pkg-clean.json');
    const mockPackage = {
      package_id: 'EVP-CLEAN',
      gate_state: 'PASSED',
      policy_applied: {
        rules: {
          supply_chain_rules: {
            block_cisa_kev_active: true,
            max_p1_cves: 0
          }
        }
      },
      supply_chain_evidence: {
        vulnerabilities: []
      }
    };
    fs.writeFileSync(packagePath, JSON.stringify(mockPackage));

    const exitCode = await runCli([
      'reevaluate',
      '--package', packagePath,
      '--offline',
      '--json'
    ]);

    assert.notStrictEqual(exitCode, 0);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
